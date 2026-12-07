"""
parking_core.py - Fonctions communes (notebook Colab + application Streamlit)
Smart Parking AIoT - M2 SDIA 2026/2027
Garantit que l'entrainement et la prediction utilisent EXACTEMENT les memes features.

Securite (ESP32 -> MQTT TLS -> passerelle Python -> ThingSpeak) :
  - les FEATURES / le nettoyage ne changent pas : le schema ThingSpeak (field1..7) est identique,
    les modeles entraines restent donc valides ;
  - ajout de fonctions SECURITE (AES-256-GCM, validation de la telemetrie, rapport d'integrite,
    masquage de secrets, politique de mot de passe). Aucun secret n'est stocke dans ce fichier ;
  - ajout de 3 detecteurs d'anomalies PAR REGLES (capteur en panne, capteur bloque, place qui clignote) :
    ils ne modifient ni clean_feeds ni les FEATURES, les modeles entraines restent donc valides.
"""
import hashlib
import hmac
import json
import os
import numpy as np
import pandas as pd

SEUIL_CM = 20.0            # seuil d'occupation (identique au firmware ESP32)
PLACES = [1, 2, 3]
SESSION_GAP_S = 120        # un trou > 120 s = nouvelle session de collecte
TARGET_TOL_S = 15          # tolerance pour retrouver l'etat a t+horizon

FEATURES = [
    "dist", "occ", "dist_lag1", "delta", "dt", "vitesse",
    "dist_mean3", "dist_std3", "time_in_state_s",
    "autres_occ", "taux", "taux_lag1",
]
ANOMALY_FEATURES = ["dist", "delta", "abs_delta", "vitesse"]

# --- securite de la telemetrie (doit rester identique au firmware ESP32 et a la passerelle Python)
AES_NONCE_LEN = 12         # octets : nonce aleatoire place au debut du paquet
AES_TAG_LEN = 16           # octets : tag d'authentification GCM place a la fin du paquet
STATES_OK = ("OCCUPEE", "LIBRE")
DIST_MIN_CM, DIST_MAX_CM = 0.0, 400.0   # HC-SR04

# --- anomalies par regles (seuils ajustables)
STUCK_MIN_N = 30           # capteur bloque : nombre minimal de mesures consecutives identiques ...
STUCK_MIN_S = 300          # ... ET duree minimale (s)
STUCK_TOL_CM = 0.05        # ecart max (cm) entre deux mesures pour les considerer "identiques"
STUCK_OTHERS_MOVE_CM = 1.0 # les AUTRES capteurs doivent avoir bouge d'au moins ca (le systeme est vivant)
FLICKER_WINDOW_S = 120     # place qui clignote : fenetre glissante (s) ...
FLICKER_MIN_CHANGES = 4    # ... et nombre minimal de changements d'etat dans cette fenetre


# ------------------------------------------------------------------ chargement
def clean_feeds(df: pd.DataFrame, report: dict = None) -> pd.DataFrame:
    """Export ThingSpeak (field1..7) -> DataFrame propre et valide, trie chronologiquement.

    - si la colonne `entry_id` (identifiant ThingSpeak, strictement croissant) est presente, elle est
      CONSERVEE et sert de cle de deduplication : deux mesures distinctes enregistrees dans la meme seconde
      ne sont plus confondues (avant : drop_duplicates sur l'horodatage seul -> perte silencieuse) ;
      sans `entry_id` (CSV historique du notebook) le comportement historique est inchange ;
    - tri stable sur (ts, entry_id) : la derniere ligne est toujours la derniere mesure ;
    - si `report` (dict) est fourni, il est rempli avec ce qui a ete ecarte (transparence : rien n'est perdu en silence).
    """
    d = df.copy()
    rename = {"field1": "occ_1", "field2": "occ_2", "field3": "occ_3",
              "field4": "dist_1", "field5": "dist_2", "field6": "dist_3",
              "field7": "taux"}
    d = d.rename(columns=rename)
    # ISO8601 : accepte les horodatages avec ET sans fractions de seconde dans la meme colonne
    # (sans cela, pandas deduit le format de la 1re ligne et met NaT partout ailleurs)
    # utc=True : un horodatage avec decalage (+01:00) ou en 'Z' est converti proprement en UTC
    d["ts"] = pd.to_datetime(d["created_at"], utc=True, errors="coerce", format="ISO8601")
    has_id = "entry_id" in d.columns
    if has_id:
        d["entry_id"] = pd.to_numeric(d["entry_id"], errors="coerce")
    cols = ["ts"] + (["entry_id"] if has_id else []) + list(rename.values())
    n_raw = len(d)
    d = d[cols]
    manquant = d["ts"].isna() | d[["dist_1", "dist_2", "dist_3"]].isna().any(axis=1)
    d = d[~manquant]
    n_dup = 0
    if has_id:
        dup = d["entry_id"].notna() & d.duplicated(subset="entry_id", keep="last")
        n_dup = int(dup.sum())
        d = d[~dup].sort_values(["ts", "entry_id"], kind="mergesort").reset_index(drop=True)
    else:
        n0 = len(d)
        d = d.drop_duplicates(subset="ts").sort_values("ts").reset_index(drop=True)
        n_dup = n0 - len(d)

    # Validation physique (HC-SR04 : 2 a 400 cm)
    n1 = len(d)
    ok = pd.concat([(d[f"dist_{p}"] > 0) & (d[f"dist_{p}"] <= 400) for p in PLACES], axis=1).all(axis=1)
    d = d[ok].reset_index(drop=True)
    if report is not None:
        report.update({"lignes_brutes": int(n_raw), "lignes_conservees": int(len(d)),
                       "valeurs_manquantes": int(manquant.sum()), "doublons": int(n_dup),
                       "hors_plage": int(n1 - len(d)),
                       "ecartees": int(n_raw - len(d))})

    # Etat recalcule depuis la distance = source de verite
    for p in PLACES:
        d[f"occ_{p}"] = (d[f"dist_{p}"] < SEUIL_CM).astype(int)
    d["taux"] = d[[f"occ_{p}" for p in PLACES]].mean(axis=1) * 100

    gap = d["ts"].diff().dt.total_seconds()
    d["gap_s"] = gap.fillna(0)
    d["session"] = (gap > SESSION_GAP_S).cumsum()
    return d


# ------------------------------------------------------------------- features
def build_features(d: pd.DataFrame) -> pd.DataFrame:
    """Format 'long' : une ligne = (instant, place). Sans cible."""
    frames = []
    for p in PLACES:
        others = [q for q in PLACES if q != p]
        x = pd.DataFrame({
            "ts": d["ts"], "session": d["session"], "place": p,
            "dist": d[f"dist_{p}"], "occ": d[f"occ_{p}"],
            "autres_occ": d[[f"occ_{q}" for q in others]].sum(axis=1),
            "taux": d["taux"],
        })
        g = x.groupby("session", sort=False)
        x["dist_lag1"] = g["dist"].shift(1).fillna(x["dist"])
        x["dt"] = g["ts"].diff().dt.total_seconds().fillna(0)
        x["delta"] = x["dist"] - x["dist_lag1"]
        x["abs_delta"] = x["delta"].abs()
        x["vitesse"] = np.where(x["dt"] > 0, x["delta"] / x["dt"].replace(0, np.nan), 0.0)
        x["vitesse"] = x["vitesse"].fillna(0)
        # moyenne / ecart-type glissants (fenetre 3, min_periods=1) calcules sans lambda (x30 plus rapide)
        w = np.column_stack([x["dist"].to_numpy(), g["dist"].shift(1).to_numpy(), g["dist"].shift(2).to_numpy()])
        cnt = (~np.isnan(w)).sum(axis=1)
        mu = np.nansum(w, axis=1) / cnt
        ss = np.nansum((w - mu[:, None]) ** 2, axis=1)
        x["dist_mean3"] = mu
        x["dist_std3"] = np.where(cnt > 1, np.sqrt(ss / np.maximum(cnt - 1, 1)), 0.0)
        x["taux_lag1"] = g["taux"].shift(1).fillna(x["taux"])
        # duree (s) depuis le dernier changement d'etat, dans la session
        run = (x["occ"] != x.groupby("session")["occ"].shift()).cumsum()
        start = x.groupby(run)["ts"].transform("min")
        x["time_in_state_s"] = (x["ts"] - start).dt.total_seconds()
        frames.append(x)
    out = pd.concat(frames).sort_values(["ts", "place"]).reset_index(drop=True)
    return out


def add_target(feat: pd.DataFrame, horizon_s: int) -> pd.DataFrame:
    """Ajoute y = etat de la place a t+horizon (merge_asof, tolerance 15 s)."""
    parts = []
    for p, g in feat.groupby("place"):
        left = g.copy()
        left["ts_target"] = left["ts"] + pd.Timedelta(seconds=horizon_s)
        right = g[["ts", "occ"]].rename(columns={"ts": "ts_target", "occ": "y"})
        m = pd.merge_asof(left.sort_values("ts_target"), right.sort_values("ts_target"),
                          on="ts_target", direction="nearest",
                          tolerance=pd.Timedelta(seconds=TARGET_TOL_S))
        parts.append(m)
    out = pd.concat(parts).dropna(subset=["y"]).sort_values(["ts", "place"]).reset_index(drop=True)
    out["y"] = out["y"].astype(int)
    return out


# -------------------------------------------------------------------- analyses
def sejours(d: pd.DataFrame) -> pd.DataFrame:
    """Reconstruit les sejours (arrivee -> depart) par place (version vectorisee)."""
    parts = []
    for p in PLACES:
        s = d[["ts", "session", f"occ_{p}"]].rename(columns={f"occ_{p}": "occ"}).reset_index(drop=True)
        change = (s["occ"] != s["occ"].shift()) | (s["session"] != s["session"].shift())
        run = change.cumsum()
        agg = s.groupby(run).agg(occ=("occ", "first"), debut=("ts", "first"), fin=("ts", "last"))
        agg = agg[agg["occ"] == 1].copy()
        agg["place"] = p
        agg["duree_s"] = (agg["fin"] - agg["debut"]).dt.total_seconds()
        parts.append(agg[["place", "debut", "fin", "duree_s"]])
    return pd.concat(parts).reset_index(drop=True)


# ------------------------------------------------------ anomalies par regles (sans modele)
_EMPTY = {
    "panne": ["place", "debut", "fin", "n", "cause"],
    "bloque": ["place", "debut", "fin", "duree_s", "n", "distance_cm"],
    "clignote": ["place", "debut", "fin", "changements"],
}


def _empty(kind: str) -> pd.DataFrame:
    return pd.DataFrame({c: [] for c in _EMPTY[kind]})


def detect_sensor_failures(raw) -> pd.DataFrame:
    """CAPTEUR EN PANNE : mesure absente (champ vide) ou hors plage physique (<= 0 ou > 400 cm) dans l'export BRUT.

    clean_feeds ecarte ces lignes ; on les detecte donc AVANT nettoyage. Les episodes consecutifs sont regroupes.
    Si les 3 capteurs sont mauvais en meme temps, c'est plutot la chaine (passerelle / ThingSpeak) qu'un capteur :
    la cause l'indique. Retourne : place, debut, fin, n, cause.
    """
    if raw is None or len(raw) == 0:
        return _empty("panne")
    v = pd.DataFrame({"ts": pd.to_datetime(raw["created_at"], utc=True, errors="coerce", format="ISO8601")})
    for p in PLACES:
        v[f"dist_{p}"] = pd.to_numeric(raw[f"field{3 + p}"], errors="coerce").to_numpy()
    v = v.dropna(subset=["ts"]).sort_values("ts", kind="mergesort").reset_index(drop=True)
    manq = {p: v[f"dist_{p}"].isna() for p in PLACES}
    bad = {p: manq[p] | (v[f"dist_{p}"] <= DIST_MIN_CM) | (v[f"dist_{p}"] > DIST_MAX_CM) for p in PLACES}
    tous = pd.concat(bad.values(), axis=1).all(axis=1)
    parts = []
    for p in PLACES:
        b = bad[p]
        if not b.any():
            continue
        ep = (b != b.shift()).cumsum()
        cause = np.select([tous, manq[p]], ["entree vide (3 capteurs : chaine ?)", "valeur absente"],
                          "hors plage physique (<=0 ou >400 cm)")
        g = pd.DataFrame({"ep": ep[b].to_numpy(), "ts": v.loc[b, "ts"].to_numpy(), "cause": cause[b.to_numpy()]})
        g["ts"] = pd.to_datetime(g["ts"], utc=True)
        a = g.groupby("ep").agg(debut=("ts", "first"), fin=("ts", "last"), n=("ts", "size"), cause=("cause", "first"))
        a["place"] = p
        parts.append(a[_EMPTY["panne"]])
    return pd.concat(parts).sort_values("debut").reset_index(drop=True) if parts else _empty("panne")


def detect_stuck(d: pd.DataFrame) -> pd.DataFrame:
    """CAPTEUR BLOQUE : distance (quasi) identique sur >= STUCK_MIN_N mesures ET >= STUCK_MIN_S secondes, alors que
    les autres capteurs, eux, bougent (sinon on ne peut pas distinguer un capteur bloque d'un parking calme).
    Un capteur ultrason reel a toujours un peu de bruit : une valeur figee a 0,05 cm pres est suspecte.
    Retourne : place, debut, fin, duree_s, n, distance_cm.
    """
    parts = []
    for p in PLACES:
        others = [q for q in PLACES if q != p]
        a = pd.DataFrame({"ts": d["ts"].to_numpy(), "v": d[f"dist_{p}"].to_numpy()})
        a["ts"] = pd.to_datetime(a["ts"], utc=True)
        for q in others:
            a[f"o{q}"] = d[f"dist_{q}"].to_numpy()
        change = (a["v"].diff().abs() > STUCK_TOL_CM) | (d["session"].to_numpy() != d["session"].shift().to_numpy())
        a["run"] = change.cumsum()
        spec = {"debut": ("ts", "first"), "fin": ("ts", "last"), "n": ("ts", "size"),
                "vmin": ("v", "min"), "vmax": ("v", "max"), "distance_cm": ("v", "mean")}
        for q in others:
            spec[f"o{q}_min"], spec[f"o{q}_max"] = (f"o{q}", "min"), (f"o{q}", "max")
        g = a.groupby("run").agg(**spec)
        g["duree_s"] = (g["fin"] - g["debut"]).dt.total_seconds()
        g["autres_bougent"] = np.max([(g[f"o{q}_max"] - g[f"o{q}_min"]).to_numpy() for q in others], axis=0)
        ok = ((g["n"] >= STUCK_MIN_N) & (g["duree_s"] >= STUCK_MIN_S)
              & ((g["vmax"] - g["vmin"]) <= 2 * STUCK_TOL_CM) & (g["autres_bougent"] >= STUCK_OTHERS_MOVE_CM))
        g = g[ok].copy()
        g["place"] = p
        parts.append(g[_EMPTY["bloque"]])
    return pd.concat(parts).sort_values("debut").reset_index(drop=True) if parts else _empty("bloque")


def detect_flicker(d: pd.DataFrame) -> pd.DataFrame:
    """PLACE QUI CLIGNOTE : >= FLICKER_MIN_CHANGES changements d'etat (libre <-> occupee) dans une fenetre glissante
    de FLICKER_WINDOW_S secondes (une voiture ne se gare pas et ne repart pas toutes les 30 s : capteur instable,
    objet qui oscille autour du seuil de 20 cm...). Retourne : place, debut, fin, changements.
    """
    parts = []
    for p in PLACES:
        occ = d[f"occ_{p}"].reset_index(drop=True)
        ses = d["session"].reset_index(drop=True)
        ts = pd.DatetimeIndex(pd.to_datetime(d["ts"].to_numpy(), utc=True))
        ch = ((occ != occ.shift()) & (ses == ses.shift())).astype(int)
        cnt = pd.Series(ch.to_numpy(), index=ts).rolling(f"{FLICKER_WINDOW_S}s").sum().to_numpy()
        flag = pd.Series(cnt >= FLICKER_MIN_CHANGES)
        if not flag.any():
            continue
        ep = (flag != flag.shift()).cumsum()
        g = pd.DataFrame({"ep": ep[flag].to_numpy(), "ts": ts[flag.to_numpy()], "c": cnt[flag.to_numpy()]})
        a = g.groupby("ep").agg(debut=("ts", "first"), fin=("ts", "last"), changements=("c", "max"))
        a["changements"] = a["changements"].astype(int)
        a["place"] = p
        parts.append(a[_EMPTY["clignote"]])
    return pd.concat(parts).sort_values("debut").reset_index(drop=True) if parts else _empty("clignote")


def detect_rule_anomalies(raw, d: pd.DataFrame) -> dict:
    """Les 3 anomalies par regles : {"panne": df, "bloque": df, "clignote": df}.
    `raw` = export ThingSpeak AVANT nettoyage (ou None), `d` = sortie de clean_feeds."""
    return {"panne": detect_sensor_failures(raw),
            "bloque": detect_stuck(d) if len(d) else _empty("bloque"),
            "clignote": detect_flicker(d) if len(d) else _empty("clignote")}


# -------------------------------------------------------------------- securite
def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_password(password: str, salt: bytes = None, iterations: int = 200_000):
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return {"salt": salt.hex(), "hash": dk.hex(), "iterations": iterations}


def verify_password(password: str, rec: dict) -> bool:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(rec["salt"]),
                             int(rec["iterations"]))
    return hmac.compare_digest(dk.hex(), rec["hash"])


# ------------------------------------------- securite : telemetrie ESP32 (AES-256-GCM)
# Format du paquet MQTT : nonce (12 o) | texte chiffre | tag GCM (16 o)  -> JSON UTF-8 une fois dechiffre.
# La cle (64 caracteres hexa = 32 octets) vient de l'environnement (.env cote Python, secrets.h cote ESP32).
# L'application Streamlit n'a PAS besoin de cette cle : seuls la passerelle et le notebook de test l'utilisent.
def _aesgcm(key_hex: str):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM   # import tardif : Streamlit n'en a pas besoin
    except ImportError as e:                                               # pragma: no cover
        raise ImportError("Le module 'cryptography' est requis (pip install cryptography)") from e
    try:
        key = bytes.fromhex(key_hex or "")
    except ValueError as e:
        raise ValueError("Cle AES invalide : caracteres hexadecimaux attendus") from e
    if len(key) != 32:
        raise ValueError("La cle AES doit contenir 64 caracteres hexadecimaux (AES-256)")
    return AESGCM(key)


def encrypt_telemetry(message: dict, key_hex: str) -> bytes:
    """Chiffre un message comme le firmware ESP32 (utile pour les tests d'interoperabilite)."""
    nonce = os.urandom(AES_NONCE_LEN)
    data = json.dumps(message, separators=(",", ":")).encode("utf-8")
    return nonce + _aesgcm(key_hex).encrypt(nonce, data, None)


def decrypt_telemetry(packet: bytes, key_hex: str) -> dict:
    """Dechiffre + authentifie un paquet. Leve ValueError si le paquet est invalide ou falsifie."""
    if not isinstance(packet, (bytes, bytearray)) or len(packet) < AES_NONCE_LEN + AES_TAG_LEN:
        raise ValueError("paquet trop court")
    nonce, body = bytes(packet[:AES_NONCE_LEN]), bytes(packet[AES_NONCE_LEN:])
    try:
        plain = _aesgcm(key_hex).decrypt(nonce, body, None)
        msg = json.loads(plain.decode("utf-8"))
    except Exception as e:                                   # tag invalide, JSON invalide, etc.
        raise ValueError("echec du dechiffrement ou de l'authentification") from e
    if not isinstance(msg, dict):
        raise ValueError("charge utile inattendue")
    return msg


def validate_telemetry(msg: dict) -> dict:
    """Valide un message dechiffre (memes regles que la passerelle) et le normalise.

    Retourne {place, state, dist, sensor_ok, ts, seq}. Leve ValueError si le message est refuse.
    - capteur en panne (state UNKNOWN / distance null) : accepte avec dist=None, sensor_ok=False
      (la passerelle ne l'envoie pas a ThingSpeak) ;
    - etat incoherent avec la distance (seuil SEUIL_CM) : refuse (message forge ou capteur defaillant).
    """
    if not isinstance(msg, dict):
        raise ValueError("message non dictionnaire")
    try:
        place = int(str(msg.get("space_id"))[-1])
    except (ValueError, TypeError):
        raise ValueError("space_id invalide")
    if place not in PLACES:
        raise ValueError(f"place hors plage : {place}")
    state = msg.get("state")
    dist = msg.get("distance_cm")
    if state == "UNKNOWN" or dist is None:
        return {"place": place, "state": "UNKNOWN", "dist": None, "sensor_ok": False,
                "ts": msg.get("ts"), "seq": msg.get("seq")}
    if state not in STATES_OK:
        raise ValueError(f"etat invalide : {state!r}")
    try:
        dist = float(dist)
    except (ValueError, TypeError):
        raise ValueError("distance non numerique")
    if not np.isfinite(dist) or not (DIST_MIN_CM < dist <= DIST_MAX_CM):
        raise ValueError(f"distance hors plage physique : {dist}")
    if (state == "OCCUPEE") != (dist < SEUIL_CM):
        raise ValueError("etat incoherent avec la distance")
    return {"place": place, "state": state, "dist": dist, "sensor_ok": True,
            "ts": msg.get("ts"), "seq": msg.get("seq")}


def integrity_report(raw: pd.DataFrame) -> dict:
    """Controle d'integrite d'un export ThingSpeak AVANT nettoyage (n'altere pas clean_feeds).

    Compte ce que clean_feeds ecarte ou recalcule : doublons, valeurs manquantes, distances hors plage,
    etats declares incoherents avec la distance (donnee forgee / capteur defaillant), taux incoherent,
    intervalles inferieurs a la limite ThingSpeak (15 s).
    """
    d = raw.copy()
    n = len(d)
    ts = pd.to_datetime(d["created_at"], utc=True, errors="coerce", format="ISO8601")
    dist = {p: pd.to_numeric(d[f"field{3 + p}"], errors="coerce") for p in PLACES}
    occ = {p: pd.to_numeric(d[f"field{p}"], errors="coerce") for p in PLACES}
    manquant = ts.isna() | pd.concat(dist.values(), axis=1).isna().any(axis=1)
    hors_plage = pd.concat([(dist[p] <= 0) | (dist[p] > 400) for p in PLACES], axis=1).any(axis=1)
    incoherent = pd.concat([(occ[p] != (dist[p] < SEUIL_CM).astype(float)) & occ[p].notna() & dist[p].notna()
                            for p in PLACES], axis=1).any(axis=1)
    taux_calc = pd.concat([(dist[p] < SEUIL_CM).astype(float) for p in PLACES], axis=1).mean(axis=1) * 100
    taux = pd.to_numeric(d["field7"], errors="coerce")
    taux_incoh = ((taux - taux_calc).abs() > 1.0) & taux.notna()
    gaps = ts.sort_values().diff().dt.total_seconds()
    rep = {
        "lignes": int(n),
        "doublons_horodatage": int(ts.duplicated().sum()),
        "valeurs_manquantes": int(manquant.sum()),
        "distances_hors_plage": int(hors_plage.sum()),
        "etat_incoherent_avec_distance": int(incoherent.sum()),
        "taux_incoherent": int(taux_incoh.sum()),
        "intervalles_sous_15s": int((gaps < 15).sum()),
    }
    rep["taux_anomalies_pct"] = round(100 * (rep["doublons_horodatage"] + rep["valeurs_manquantes"]
                                              + rep["distances_hors_plage"] + rep["etat_incoherent_avec_distance"]) / max(n, 1), 3)
    return rep


def mask_secret(value: str, keep: int = 2) -> str:
    """Masque un secret pour les logs / l'interface (jamais d'affichage en clair)."""
    if not value:
        return "(vide)"
    return value[:keep] + "*" * max(len(value) - keep, 4) if len(value) > keep else "*" * 4


def validate_password_strength(password: str, min_len: int = 10):
    """Politique de mot de passe : (ok, message)."""
    if len(password) < min_len:
        return False, f"minimum {min_len} caracteres"
    classes = sum([any(c.islower() for c in password), any(c.isupper() for c in password),
                   any(c.isdigit() for c in password), any(not c.isalnum() for c in password)])
    if classes < 3:
        return False, "melangez au moins 3 types : minuscules, majuscules, chiffres, symboles"
    return True, "ok"
