"""
Smart Parking AIoT - Application Streamlit
M2 SDIA 2026/2027 - AIoT | Dashboard + IA + Securite

Lancement : PARKING_DIR=/chemin/AIoT_SmartParking streamlit run app.py
Arborescence attendue (creee par le notebook) :
  PARKING_DIR/feeds.csv, parking_core.py, app.py
  PARKING_DIR/artifacts/{smart_parking_model.joblib, .sha256, metrics.json}
  PARKING_DIR/security/{users.json, config.json}

Securite de la chaine (ESP32 -> MQTT TLS 8883 + AES-256-GCM -> passerelle Python -> ThingSpeak) :
  - cette application ne detient NI la cle AES NI les identifiants MQTT (moindre privilege) : elle ne lit
    que le canal ThingSpeak (prive) avec une Read API Key ;
  - secrets lus depuis l'environnement / un fichier .env (jamais dans le code) :
      THINGSPEAK_CHANNEL, THINGSPEAK_READ_KEY (le .env doit etre dans .gitignore).

Anomalies (6 types) : saut brusque + valeur aberrante (Isolation Forest), trou de connexion (> 120 s), puis 3 regles
simples ajoutees dans parking_core.py : capteur en panne, capteur bloque, place qui clignote.

Temps reel : l'historique ThingSpeak est accumule en memoire (cle = entry_id), complete par de petites
requetes incrementales ; l'actualisation automatique repose sur st.fragment(run_every=...) (sans time.sleep).
"""
import base64
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import plotly.graph_objects as go
import requests
import streamlit as st

BASE = Path(os.environ.get("PARKING_DIR", Path(__file__).resolve().parent))
sys.path.insert(0, str(BASE))
try:                                    # .env optionnel (python-dotenv) : secrets hors du code, comme la passerelle
    from dotenv import load_dotenv
    load_dotenv(BASE / ".env")
except ImportError:
    pass
from parking_core import (ANOMALY_FEATURES, FEATURES, FLICKER_MIN_CHANGES, FLICKER_WINDOW_S, PLACES,  # noqa: E402
                          SEUIL_CM, SESSION_GAP_S, STUCK_MIN_S, add_target, build_features, clean_feeds,
                          detect_rule_anomalies, sejours, sha256_file, verify_password)

ART, SEC = BASE / "artifacts", BASE / "security"
MODEL_PATH, HASH_PATH = ART / "smart_parking_model.joblib", ART / "smart_parking_model.sha256"
LOCAL_TZ = "Africa/Algiers"
LIBRE, OCC, AMBER, INK, MUTED = "#0F9D8A", "#E5484D", "#F5A524", "#0B1B2B", "#64748B"
PLACE_COLORS = ["#0B1B2B", "#3B82F6", "#94A3B8"]          # courbes par place (l'orange reste réservé aux alertes)
CAR_COLORS = {1: ("#D9434A", "#B52F36"), 2: ("#C2373F", "#9E2830"), 3: ("#E5555B", "#C23E44")}
MAX_FAILS, LOCK_SECONDS = 5, 300
EXCLUDED_HORIZONS = {600}                # horizon retiré de l'interface (le modèle déjà entraîné n'a pas besoin d'être réentraîné)
SRC_LIVE, SRC_CSV = "Temps réel (ThingSpeak)", "Historique (CSV)"
LIVE_FULL, LIVE_INCR = 8000, 100        # 1er chargement (max ThingSpeak) / requetes incrementales (~27 min a 16 s)
LIVE_MIN_GAP_S = 4                      # au plus 1 requete HTTP / 4 s, toutes sessions confondues
LIVE_MAX_ROWS = 100_000                 # plafond memoire de l'historique accumule
JUMP_CM = 30.0                          # anomalie IF avec |variation| >= 30 cm = "saut brusque", sinon "valeur aberrante"
RECENT_RULE_S = 300                     # une anomalie par regle est "recente" (alerte tableau de bord) si elle date de < 5 min
LIVE_POLL_DEFAULT_S = 8                 # tant que la cadence reelle n'est pas connue (envoi ThingSpeak ~ 1 / 16 s)

st.set_page_config(page_title="Smart Parking AIoT", page_icon="🅿️", layout="wide")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;700&display=swap');
:root { --ink:#0B1B2B; --mut:#64748B; --line:#E2E8F0; --free:#0F9D8A; --occ:#E5484D; --warn:#F5A524; --bg:#F3F6FA; }
html, body, [class*="css"] { font-family:'Manrope', sans-serif; }
.stApp { background: var(--bg); }
.block-container { padding-top:1.2rem; max-width:1380px; }
h1, h2, h3, h4 { letter-spacing:-0.015em; color:var(--ink); }
[data-testid="stSidebar"] { background:#FFFFFF; border-right:1px solid var(--line); }
.brand { display:flex; align-items:center; gap:.7rem; background:linear-gradient(135deg,#0B1B2B,#14405E); color:#fff; padding:.8rem 1rem; border-radius:14px; margin-bottom:.6rem; }
.brand .bl { font-size:1.6rem; } .brand .bt { font-weight:800; font-size:1.05rem; } .brand .bs { font-size:.72rem; color:#9FB3C8; }
[data-testid="stVerticalBlockBorderWrapper"] { background:#fff; border-radius:14px; }
/* bandeau titre */
.hdr { display:flex; align-items:center; justify-content:space-between; gap:1rem; margin:0 0 1.1rem;
  background:linear-gradient(120deg,#0B1B2B 0%,#14405E 70%,#0F6F73 100%); padding:1.15rem 1.5rem; border-radius:16px;
  box-shadow:0 8px 24px rgba(11,27,43,.14); position:relative; overflow:hidden; }
.hdr::after { content:""; position:absolute; inset:0; opacity:.07;
  background-image:linear-gradient(#fff 1px,transparent 1px),linear-gradient(90deg,#fff 1px,transparent 1px); background-size:28px 28px; pointer-events:none; }
.hdr h1 { font-size:1.55rem; margin:0; color:#fff; font-weight:800; }
.hdr small { color:#9FB3C8; }
.pill { padding:.32rem .8rem; border-radius:999px; font-size:.78rem; font-weight:700; white-space:nowrap; z-index:1; }
.pill.on { background:rgba(15,157,138,.22); color:#5EE6CF; } .pill.off { background:rgba(229,72,77,.22); color:#FF9DA1; }
.pill.hist { background:rgba(245,165,36,.2); color:#FFD27A; }
/* KPI */
.kpi { display:flex; align-items:center; gap:.9rem; border:1px solid var(--line); border-radius:14px; padding:.95rem 1.1rem; background:#fff; box-shadow:0 1px 2px rgba(11,27,43,.04); }
.kpi .ic { width:44px; height:44px; border-radius:12px; display:flex; align-items:center; justify-content:center; font-size:1.3rem; flex:none; }
.kpi .ic.free { background:#DDF4EF; } .kpi .ic.occ { background:#FCE7E8; } .kpi .ic.warn { background:#FDF1D6; } .kpi .ic.ink { background:#E6EDF5; } .kpi .ic.blue { background:#E0ECFF; }
.kpi .l { color:var(--mut); font-size:.78rem; font-weight:600; }
.kpi .v { font-family:'JetBrains Mono',monospace; font-size:1.7rem; font-weight:700; color:var(--ink); line-height:1.15; }
.kpi .s { color:var(--mut); font-size:.74rem; }
/* parking */
.lot { background:linear-gradient(180deg,#18232F,#223244); border-radius:18px; padding:14px 14px 12px; box-shadow:0 10px 28px rgba(11,27,43,.22); }
.lot-head { display:flex; justify-content:space-between; color:#9FB3C8; font-size:.76rem; font-weight:600; padding:0 6px 10px; }
.bays { display:grid; grid-template-columns:repeat(3,1fr); }
.bay { border-left:3px solid rgba(255,255,255,.7); padding:6px 8px 4px; text-align:center; }
.bay:last-child { border-right:3px solid rgba(255,255,255,.7); }
.bay.occ { background:linear-gradient(180deg,rgba(229,72,77,.20),rgba(229,72,77,.03)); }
.bay.free { background:linear-gradient(180deg,rgba(15,157,138,.24),rgba(15,157,138,.03)); }
.bay.warn { background:linear-gradient(180deg,rgba(245,165,36,.26),rgba(245,165,36,.04)); }
.bay img { width:100%; max-width:210px; display:block; margin:0 auto; }
.bay-info { background:#fff; border-radius:12px; padding:.6rem .75rem .65rem; margin:4px 2px 6px; text-align:left; }
.bi-top { display:flex; justify-content:space-between; align-items:center; gap:.3rem; flex-wrap:wrap; }
.bi-n { font-weight:800; color:var(--ink); }
.badge { font-size:.68rem; font-weight:800; padding:.18rem .55rem; border-radius:999px; margin-left:.25rem; }
.badge.occ { background:#FCE7E8; color:#B3282D; } .badge.free { background:#DDF4EF; color:#0B6F61; } .badge.warn { background:#FDF1D6; color:#8A5E00; }
.bi-d { font-family:'JetBrains Mono',monospace; font-size:1.55rem; font-weight:700; color:var(--ink); margin:.15rem 0 0; }
.bi-d small { font-size:.8rem; color:var(--mut); }
.bi-m { color:var(--mut); font-size:.72rem; }
.bi-bar { height:7px; background:#EEF2F6; border-radius:4px; margin:.45rem 0 .25rem; overflow:hidden; }
.bi-bar span { display:block; height:100%; background:linear-gradient(90deg,#F5A524,#E5484D); }
.lot-road { height:8px; margin-top:6px; border-radius:4px; opacity:.55; background:repeating-linear-gradient(90deg,#F5A524 0 22px,transparent 22px 44px); }
/* alertes */
.alert { border-radius:10px; padding:.6rem .85rem; margin:.35rem 0; font-size:.88rem; border-left:5px solid; }
.alert.crit { background:#FCE7E8; color:#8E1F24; border-color:#E5484D; }
.alert.warn { background:#FDF1D6; color:#6F4A00; border-color:#F5A524; }
.alert.ok { background:#DDF4EF; color:#0B6F61; border-color:#0F9D8A; }
</style>
""", unsafe_allow_html=True)


# ============================================================ utilitaires UI
def show(fig, key=None):
    fig.update_layout(template="plotly_white", margin=dict(l=12, r=12, t=48, b=12),
                      font=dict(family="Manrope, sans-serif", color="#0B1B2B"), title_font=dict(size=15),
                      legend=dict(orientation="h", y=-0.2), paper_bgcolor="#FFFFFF", plot_bgcolor="#FFFFFF",
                      hoverlabel=dict(font_family="Manrope, sans-serif"), uirevision=key or "keep")
    fig.update_xaxes(gridcolor="#EEF2F6", zeroline=False)
    fig.update_yaxes(gridcolor="#EEF2F6", zeroline=False)
    try:
        st.plotly_chart(fig, width="stretch", key=key)
    except TypeError:                       # anciennes versions de Streamlit
        st.plotly_chart(fig, use_container_width=True, key=key)


def table(df):
    try:
        st.dataframe(df, width="stretch", hide_index=True)
    except TypeError:
        st.dataframe(df, use_container_width=True, hide_index=True)


def kpi(col, label, value, sub="", icon="", tone="ink"):
    ic = f'<div class="ic {tone}">{icon}</div>' if icon else ""
    col.markdown(f'<div class="kpi">{ic}<div><div class="l">{label}</div><div class="v">{value}</div>'
                 f'<div class="s">{sub}</div></div></div>', unsafe_allow_html=True)


def fmt_dur(s):
    s = int(max(s, 0))
    if s < 90: return f"{s} s"
    if s < 5400: return f"{s // 60} min"
    if s < 172800: return f"{s / 3600:.1f} h"
    return f"{s / 86400:.1f} j"


# ================================================================== securite
def audit(event, user="-", detail=""):
    """Journal d'audit append-only (jamais de mot de passe)."""
    try:
        SEC.mkdir(parents=True, exist_ok=True)
        rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "user": user,
               "event": event, "detail": detail}
        with open(SEC / "audit.log", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


def load_users():
    p = SEC / "users.json"
    return json.loads(p.read_text()) if p.exists() else None


def load_config():
    cfg = {}
    p = SEC / "config.json"
    if p.exists():
        cfg = json.loads(p.read_text())
    # les variables d'environnement ont priorite (deploiement propre)
    cfg["thingspeak_channel"] = os.environ.get("THINGSPEAK_CHANNEL", cfg.get("thingspeak_channel", ""))
    cfg["thingspeak_read_key"] = os.environ.get("THINGSPEAK_READ_KEY", cfg.get("thingspeak_read_key", ""))
    # parametres NON secrets de la chaine IoT (affiches dans la page Securite)
    cfg.setdefault("mqtt_broker", "broker.mqtty.com")
    cfg.setdefault("mqtt_port", 8883)
    cfg.setdefault("retention_days", 90)
    return cfg


def login_gate():
    users = load_users()
    st.session_state.setdefault("fails", 0)
    st.session_state.setdefault("locked_until", 0.0)
    if st.session_state.get("user"):
        return
    _, mid, _ = st.columns([1, 1.2, 1])
    with mid:
        st.markdown("<div class='hdr'><h1>🅿️ Smart Parking</h1></div>", unsafe_allow_html=True)
        st.caption("Accès réservé · authentification requise")
        if users is None:
            st.error("Aucun compte configuré. Exécutez la cellule « Sécurité » du notebook.")
            st.stop()
        remaining = st.session_state["locked_until"] - time.time()
        if remaining > 0:
            st.error(f"Trop de tentatives. Réessayez dans {int(remaining)} s.")
            st.stop()
        with st.form("login"):
            u = st.text_input("Identifiant")
            p = st.text_input("Mot de passe", type="password")
            ok = st.form_submit_button("Se connecter")
        if ok:
            rec = users.get(u.strip())
            valid = verify_password(p, rec) if rec else verify_password(p, {"salt": "00" * 16, "hash": "00" * 32, "iterations": 200000})
            if rec and valid:
                st.session_state.update(user=u.strip(), role=rec["role"], fails=0)
                audit("login_ok", u.strip())
                st.rerun()
            st.session_state["fails"] += 1
            audit("login_fail", u.strip()[:32], f"tentative {st.session_state['fails']}")
            if st.session_state["fails"] >= MAX_FAILS:
                st.session_state["locked_until"] = time.time() + LOCK_SECONDS
                st.session_state["fails"] = 0
                audit("lockout", u.strip()[:32])
            st.error("Identifiant ou mot de passe incorrect.")
    st.stop()


# =================================================================== donnees
class LiveStore:
    """Historique ThingSpeak accumule en memoire, partage entre les sessions (cle = entry_id).

    Pourquoi : l'ancienne version retelechargeait 8000 lignes a chaque rafraichissement, derriere un cache de 30 s
    (+ un sleep de 30 s) : l'ecran ne voyait donc une nouvelle mesure qu'apres 30 a 60 s, par paquets de 2 a 4
    entrees, alors que ThingSpeak en recoit une toutes les ~16 s. Ici on ne telecharge que les ~100 dernieres
    entrees et on les fusionne par entry_id : pas de doublon, pas de trou, ordre garanti.
    """
    def __init__(self):
        self.lock = threading.Lock()
        self.raw = pd.DataFrame()
        self.clean, self.clean_key, self.report = None, None, {}
        self.last_attempt = 0.0              # time.monotonic() de la derniere requete (reussie ou non)
        self.last_ok = None                  # datetime UTC de la derniere synchronisation reussie
        self.error = None                    # None si la derniere requete a reussi
        self.median_dt = None                # cadence reelle d'enregistrement (s)
        self.n_full = 0                      # nombre de rechargements complets (diagnostic)


@st.cache_resource(show_spinner=False)
def live_store(channel, key):
    return LiveStore()


def _http_feeds(channel, key, results):
    """N dernieres entrees du canal, en ordre chronologique (comportement de l'API ThingSpeak)."""
    params = {"results": results}
    if key:
        params["api_key"] = key
    r = requests.get(f"https://api.thingspeak.com/channels/{channel}/feeds.json",     # HTTPS + verification TLS
                     params=params, timeout=(5, 15), headers={"Cache-Control": "no-cache"})
    r.raise_for_status()
    df = pd.DataFrame(r.json().get("feeds", []))
    for c in [f"field{i}" for i in range(1, 8)]:
        if c in df: df[c] = pd.to_numeric(df[c], errors="coerce")
    if "entry_id" in df:
        df["entry_id"] = pd.to_numeric(df["entry_id"], errors="coerce")
    return df


def _merge_feeds(old, new):
    key = "entry_id" if "entry_id" in new.columns else "created_at"
    m = pd.concat([old, new], ignore_index=True) if len(old) else new
    m = m.drop_duplicates(subset=key, keep="last").sort_values(key, kind="mergesort")
    return m.tail(LIVE_MAX_ROWS).reset_index(drop=True)


def sync_live(channel, key, force=False):
    """Synchronise le magasin avec ThingSpeak. Ne leve jamais : l'etat d'erreur est dans store.error."""
    S = live_store(channel, key)
    with S.lock:
        now = time.monotonic()
        if not force and len(S.raw) and S.error is None and now - S.last_attempt < LIVE_MIN_GAP_S:
            return S                                           # donnees deja a jour : pas de requete inutile
        S.last_attempt = now
        try:
            if S.raw.empty:
                raw = _http_feeds(channel, key, LIVE_FULL); S.n_full += 1
            else:
                new = _http_feeds(channel, key, LIVE_INCR)
                if new.empty:                                   # canal vide / purge cote ThingSpeak
                    raw = new
                elif "entry_id" in new and "entry_id" in S.raw:
                    last_id = S.raw["entry_id"].max()
                    if new["entry_id"].max() < last_id:        # canal vide puis re-rempli : on repart de zero
                        raw = _http_feeds(channel, key, LIVE_FULL); S.n_full += 1
                    elif new["entry_id"].min() > last_id + 1:  # trou (appli arretee longtemps) : on comble
                        raw = _merge_feeds(S.raw, _http_feeds(channel, key, LIVE_FULL)); S.n_full += 1
                    else:
                        raw = _merge_feeds(S.raw, new)
                else:
                    raw = _merge_feeds(S.raw, new)
            S.raw, S.error, S.last_ok = raw, None, datetime.now(timezone.utc)
            ck = (len(raw), float(raw["entry_id"].max()) if "entry_id" in raw and len(raw) else None,
                  raw["created_at"].iloc[-1] if len(raw) else None)
            if ck != S.clean_key:
                rep = {}
                S.clean = clean_feeds(raw, rep) if len(raw) else None
                S.report, S.clean_key = rep, ck
                if S.clean is not None and len(S.clean) > 2:
                    dts = S.clean["ts"].tail(60).diff().dt.total_seconds()
                    dts = dts[(dts >= 1) & (dts <= SESSION_GAP_S)]
                    S.median_dt = float(dts.median()) if len(dts) else S.median_dt
        except requests.HTTPError as e:                         # canal prive : cle absente / invalide
            code = e.response.status_code if e.response is not None else "?"
            S.error = (f"accès refusé (HTTP {code}) : vérifiez la Read API Key du canal privé"
                       if code in (400, 401, 403) else f"réponse HTTP {code}")
        except Exception as e:                                  # noqa: BLE001  (le message brut peut contenir l'URL/la cle : on n'affiche que le type)
            S.error = f"{type(e).__name__} (réseau / délai dépassé)"
    return S


@st.cache_data(ttl=300, show_spinner=False)
def read_csv(path, mtime):
    return pd.read_csv(path)


def get_data(source, cfg, force=False):
    """-> (DataFrame propre trie, mode, info). mode = 'live' (ThingSpeak) ou 'hist' (CSV).

    Le mode temps reel ne bascule JAMAIS silencieusement sur le CSV : en cas d'echec, on garde les dernieres
    donnees ThingSpeak reellement recues (info['error'] renseigne, bandeau d'alerte) ou on s'arrete avec un message.
    """
    info = {"error": None, "last_ok": None, "median_dt": None, "report": {}, "raw": None}
    if source == SRC_LIVE:
        if not cfg["thingspeak_channel"]:
            st.error("Canal ThingSpeak non configuré (THINGSPEAK_CHANNEL). Le mode temps réel est indisponible : "
                     "configurez le canal ou choisissez « Historique (CSV) » dans la barre latérale.")
            st.stop()
        S = sync_live(cfg["thingspeak_channel"], cfg["thingspeak_read_key"], force)
        info.update(error=S.error, last_ok=S.last_ok, median_dt=S.median_dt, report=dict(S.report), raw=S.raw)
        if S.clean is None or S.clean.empty:
            if S.error:
                st.error(f"ThingSpeak injoignable : {S.error}. Aucune donnée temps réel disponible "
                         "(le CSV historique n'est PAS utilisé en mode temps réel).")
            else:
                st.warning("Le canal ThingSpeak ne contient encore aucune mesure exploitable.")
            st.stop()
        return S.clean.copy(), "live", info
    csv_path = BASE / "feeds.csv"
    if not csv_path.exists():
        st.error(f"Fichier introuvable : {csv_path}")
        st.stop()
    raw = read_csv(str(csv_path), csv_path.stat().st_mtime)
    info["raw"] = raw                       # export brut : necessaire pour detecter les pannes de capteur (lignes ecartees au nettoyage)
    return clean_feeds(raw), "hist", info


def adaptive_poll_s(cfg):
    """Periode d'interrogation = moitie de la cadence reelle d'enregistrement (chaque entree est vue en <= cadence/2)."""
    if cfg["thingspeak_channel"]:
        md = live_store(cfg["thingspeak_channel"], cfg["thingspeak_read_key"]).median_dt
        if md:
            return int(min(20, max(5, round(md / 2))))
    return LIVE_POLL_DEFAULT_S


def live_banner(info, mode):
    if mode == "live" and info.get("error"):
        ok = info.get("last_ok")
        since = f" Dernière synchronisation réussie : {pd.Timestamp(ok).tz_convert(LOCAL_TZ):%H:%M:%S}." if ok else ""
        st.warning(f"⚠️ ThingSpeak injoignable ({info['error']}).{since} Les données affichées sont les dernières "
                   "réellement reçues : elles peuvent ne plus être à jour. Nouvelle tentative automatique.")


@st.cache_resource(show_spinner=False)
def load_bundle():
    """Charge le modele APRES verification d'integrite (un .joblib est un pickle)."""
    if not MODEL_PATH.exists():
        return None, "Modèle absent : exécutez le notebook d'entraînement."
    if not HASH_PATH.exists():
        return None, "Empreinte SHA-256 absente : modèle refusé."
    if sha256_file(str(MODEL_PATH)) != HASH_PATH.read_text().strip():
        audit("model_integrity_fail", "-", str(MODEL_PATH))
        return None, "⚠️ Intégrité du modèle invalide (SHA-256) : chargement refusé."
    return joblib.load(MODEL_PATH), "ok"


@st.cache_data(show_spinner=False, max_entries=4)      # d change a chaque nouvelle mesure : sans plafond le cache grossirait sans fin
def features_of(d):
    return build_features(d)


def latest_by_place(feat):
    """Derniere ligne de chaque place (feat est trie par ts) : robuste meme si deux mesures partagent la meme seconde."""
    return feat.groupby("place", sort=True).tail(1).sort_values("place")


def predictions_latest(bundle, feat, horizon):
    last = latest_by_place(feat)
    proba = bundle["models"][horizon].predict_proba(last[FEATURES])[:, 1]
    return last.assign(p_occ=proba)


def anomalies_of(bundle, feat):
    a = bundle["anomaly"]
    out = feat.copy()
    out["anomalie"] = a["model"].predict(out[a["features"]]) == -1
    out["score"] = a["model"].decision_function(out[a["features"]])
    return out


def horizons_of(bundle):
    """Horizons proposés dans l'application (le +600 s est retiré)."""
    return [h for h in bundle["horizons"] if h not in EXCLUDED_HORIZONS]


def recent_rule_anomalies(info, d, n=400):
    """Anomalies par regles sur les ~n dernieres mesures, limitees aux evenements recents (RECENT_RULE_S)."""
    raw = info.get("raw")
    rules = detect_rule_anomalies(raw.tail(n) if raw is not None else None, d.tail(n))
    cutoff = d["ts"].iloc[-1] - pd.Timedelta(seconds=RECENT_RULE_S)
    return {k: (v[v["fin"] >= cutoff] if len(v) else v) for k, v in rules.items()}


def rule_alerts(rules):
    """-> (liste d'alertes (niveau, message), {place: True}) pour les 3 anomalies par regles."""
    al, places = [], {}
    for r in rules["panne"].itertuples():
        al.append(("crit", f"Capteur {r.place} en panne : {r.cause} ({r.n} mesure(s))."))
        places[int(r.place)] = True
    for r in rules["bloque"].itertuples():
        al.append(("warn", f"Capteur {r.place} bloqué à {r.distance_cm:.1f} cm depuis {fmt_dur(r.duree_s)} "
                           "alors que les autres capteurs varient."))
        places[int(r.place)] = True
    for r in rules["clignote"].itertuples():
        al.append(("warn", f"Place {r.place} instable : {r.changements} changements d'état en {FLICKER_WINDOW_S} s."))
        places[int(r.place)] = True
    return al, places


def local(ts):
    return ts.dt.tz_convert(LOCAL_TZ) if hasattr(ts, "dt") else ts.tz_convert(LOCAL_TZ)


# ====================================================================== pages
def bay_svg(p, occ, warn):
    """Place vue de dessus : voiture si occupée, place vide sinon (etat reel du capteur)."""
    tone = AMBER if warn else (OCC if occ else LIBRE)
    body, roof = CAR_COLORS[p]
    beam_end, w = (78, 42) if occ else (268, 60)
    g = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 280">',
         f'<defs><linearGradient id="bm" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{tone}" stop-opacity=".55"/>'
         f'<stop offset="1" stop-color="{tone}" stop-opacity="0"/></linearGradient>'
         f'<linearGradient id="bd" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="{roof}"/>'
         f'<stop offset=".5" stop-color="{body}"/><stop offset="1" stop-color="{roof}"/></linearGradient></defs>',
         f'<polygon points="88,18 112,18 {100 + w},{beam_end} {100 - w},{beam_end}" fill="url(#bm)"/>',
         '<rect x="76" y="0" width="48" height="19" rx="5" fill="#3B4A5E"/>',
         '<circle cx="89" cy="9.5" r="5.5" fill="#0F172A" stroke="#94A3B8" stroke-width="1.5"/>',
         '<circle cx="111" cy="9.5" r="5.5" fill="#0F172A" stroke="#94A3B8" stroke-width="1.5"/>',
         f'<circle cx="100" cy="14" r="2" fill="{tone}"/>']
    if occ:
        g.append('<g transform="translate(40,82)">'
                 '<ellipse cx="60" cy="188" rx="58" ry="9" fill="#000" opacity=".30"/>'
                 '<rect x="-1" y="30" width="12" height="30" rx="4" fill="#0B1220"/><rect x="109" y="30" width="12" height="30" rx="4" fill="#0B1220"/>'
                 '<rect x="-1" y="118" width="12" height="30" rx="4" fill="#0B1220"/><rect x="109" y="118" width="12" height="30" rx="4" fill="#0B1220"/>'
                 '<rect x="6" y="0" width="108" height="184" rx="36" fill="url(#bd)"/>'
                 '<rect x="20" y="10" width="80" height="34" rx="14" fill="#fff" opacity=".12"/>'
                 '<path d="M24 54 Q60 44 96 54 L90 84 L30 84 Z" fill="#1B2638"/>'
                 '<path d="M32 58 L52 56 L46 80 L34 80 Z" fill="#fff" opacity=".18"/>'
                 f'<rect x="28" y="84" width="64" height="48" rx="12" fill="{roof}"/>'
                 '<path d="M30 132 L90 132 L98 154 Q60 164 22 154 Z" fill="#1B2638"/>'
                 '<ellipse cx="26" cy="12" rx="9" ry="5" fill="#FDE68A"/><ellipse cx="94" cy="12" rx="9" ry="5" fill="#FDE68A"/>'
                 '<rect x="16" y="172" width="20" height="6" rx="3" fill="#FCA5A5"/><rect x="84" y="172" width="20" height="6" rx="3" fill="#FCA5A5"/>'
                 f'<rect x="-3" y="60" width="13" height="9" rx="4" fill="{body}"/><rect x="110" y="60" width="13" height="9" rx="4" fill="{body}"/>'
                 '</g>')
    else:
        g.append('<rect x="24" y="70" width="152" height="200" rx="10" fill="none" stroke="#fff" stroke-opacity=".38" stroke-width="2" stroke-dasharray="7 7"/>'
                 '<text x="100" y="196" text-anchor="middle" font-family="Arial, sans-serif" font-weight="700" font-size="96" fill="#fff" fill-opacity=".2">P</text>')
    g.append('</svg>')
    return "".join(g)


def bay_html(p, occ, dist, tis, pp, horizon, warn):
    state = "occ" if occ else "free"
    cls = f"bay {state}" + (" warn" if warn else "")
    badges = f'<span class="badge {state}">{"OCCUPÉE" if occ else "LIBRE"}</span>' + ('<span class="badge warn">⚠ anomalie</span>' if warn else "")
    bar = (f'<div class="bi-bar"><span style="width:{pp * 100:.0f}%"></span></div>'
           f'<div class="bi-m">Prévision IA · occupée dans {horizon} s : <b>{pp * 100:.0f} %</b></div>') if pp is not None else ""
    img = base64.b64encode(bay_svg(p, occ, warn).encode()).decode()
    return (f'<div class="{cls}"><img alt="Place {p}" src="data:image/svg+xml;base64,{img}"/>'
            f'<div class="bay-info"><div class="bi-top"><span class="bi-n">Place {p}</span><span>{badges}</span></div>'
            f'<div class="bi-d">{dist:.1f}<small> cm</small></div>'
            f'<div class="bi-m">Capteur HC-SR04 · {"occupée" if occ else "libre"} depuis {fmt_dur(tis)}</div>{bar}</div></div>')


def recent_table(d, n=12):
    """Dernieres mesures reellement enregistrees, en ordre chronologique (la derniere ligne = etat actuel)."""
    w = d.tail(n)
    out = pd.DataFrame({"Heure locale": local(w["ts"]).dt.strftime("%d/%m %H:%M:%S"),
                        "Δt (s)": w["gap_s"].round(0).astype(int)})
    if "entry_id" in w and w["entry_id"].notna().all():
        out.insert(0, "Entrée", w["entry_id"].astype(int).to_numpy())
    for p in PLACES:
        out[f"Place {p}"] = [f"{x:.1f} cm · {'occupée' if o else 'libre'}" for x, o in zip(w[f"dist_{p}"], w[f"occ_{p}"])]
    return out


def page_dashboard(d, mode, bundle, horizon, info=None):
    info = info or {}
    feat = features_of(d)
    last_ts = d["ts"].iloc[-1]
    age = (datetime.now(timezone.utc) - last_ts).total_seconds()
    online_max = max(90.0, 5 * (info.get("median_dt") or 16.0))     # seuil adapte a la cadence reelle (~16 s)
    online = mode == "live" and age < online_max
    last_id = d["entry_id"].iloc[-1] if "entry_id" in d and pd.notna(d["entry_id"].iloc[-1]) else None
    id_txt = f" · entrée ThingSpeak #{int(last_id)}" if last_id is not None else ""
    pill = ('<span class="pill on">● En ligne</span>' if online else
            f'<span class="pill {"off" if mode == "live" else "hist"}">'
            f'{"● Hors ligne" if mode == "live" else "Mode historique"} · dernière mesure il y a {fmt_dur(age)}</span>')
    st.markdown(f"<div class='hdr'><div><h1>Tableau de bord</h1><small>Dernière mesure : "
                f"{last_ts.tz_convert(LOCAL_TZ):%d/%m/%Y %H:%M:%S}{id_txt}</small></div>{pill}</div>", unsafe_allow_html=True)

    cur = d.iloc[-1]
    tis_last = latest_by_place(feat).set_index("place")["time_in_state_s"]
    nb_libres = int(3 - sum(cur[f"occ_{p}"] for p in PLACES))
    nb_occ = 3 - nb_libres
    pred = predictions_latest(bundle, feat, horizon) if bundle else None
    exp_free = float((1 - pred["p_occ"]).sum()) if pred is not None else None

    an = anomalies_of(bundle, feat.tail(3 * 60)) if bundle else None
    n_an = int(an["anomalie"].sum()) if an is not None else 0
    warn = {}
    if an is not None:
        last_an = latest_by_place(an)
        warn = {int(r.place): bool(r.anomalie) for r in last_an.itertuples()}
    rules = recent_rule_anomalies(info, d)                  # panne / bloque / clignote (regles simples, sans modele)
    rule_al, rule_places = rule_alerts(rules)
    for p_, v_ in rule_places.items():
        warn[p_] = warn.get(p_, False) or v_
    n_rules = sum(len(v) for v in rules.values())

    c = st.columns(5)
    kpi(c[0], "Places libres", f"{nb_libres} / 3", "état actuel des capteurs", "🟢", "free")
    kpi(c[1], "Places occupées", f"{nb_occ} / 3", "état actuel des capteurs", "🚗", "occ")
    kpi(c[2], "Taux d'occupation", f"{cur['taux']:.0f} %", "3 places surveillées", "📊", "blue")
    kpi(c[3], f"Libres prévues à +{horizon} s", f"{exp_free:.1f}" if exp_free is not None else "—", "espérance (modèle IA)", "🔮", "ink")
    kpi(c[4], "Anomalies", str(n_an + n_rules), "IA (60 dernières mesures) + règles (5 min)", "⚠️", "warn")

    st.write("")
    left, right = st.columns([2.5, 1])
    with left:
        bays = "".join(
            bay_html(p, bool(cur[f"occ_{p}"]), float(cur[f"dist_{p}"]),
                     float(tis_last[p]),
                     float(pred.loc[pred["place"] == p, "p_occ"].iloc[0]) if pred is not None else None,
                     horizon, warn.get(p, False))
            for p in PLACES)
        st.markdown('<div class="lot"><div class="lot-head"><span>🅿️ Parking · vue de dessus</span>'
                    f'<span>Capteurs ultrasons · seuil d\'occupation {SEUIL_CM:.0f} cm</span></div>'
                    f'<div class="bays">{bays}</div><div class="lot-road"></div></div>', unsafe_allow_html=True)

    with right:
        fig = go.Figure(go.Pie(labels=["Libres", "Occupées"], values=[nb_libres, nb_occ], hole=0.72, sort=False,
                               marker=dict(colors=[LIBRE, OCC]), textinfo="none"))
        fig.add_annotation(text=f"<b>{cur['taux']:.0f} %</b><br>occupé", showarrow=False, font=dict(size=22))
        fig.update_layout(title="Occupation actuelle", height=270)
        with st.container(border=True):
            show(fig, "dash_donut")

        st.subheader("Alertes")
        alerts = []
        if mode == "live" and info.get("error"):
            alerts.append(("warn", "ThingSpeak injoignable : état affiché = dernière mesure reçue."))
        if mode == "live" and not online:
            alerts.append(("crit", f"Capteurs hors ligne : aucune donnée depuis {fmt_dur(age)}."))
        if cur["taux"] >= 100:
            alerts.append(("crit", "Parking complet."))
        if pred is not None and (pred["p_occ"] > 0.5).all() and cur["taux"] < 100:
            alerts.append(("warn", f"Le parking devrait être complet dans {horizon} s."))
        alerts.extend(rule_al)
        if n_an:
            alerts.append(("warn", f"{n_an} mesure(s) anormale(s) détectée(s) récemment (voir page IA)."))
        if not alerts:
            alerts.append(("ok", "Aucune alerte active."))
        for k, m in alerts:
            st.markdown(f'<div class="alert {k}">{m}</div>', unsafe_allow_html=True)

    st.subheader("Historique récent")
    n = st.slider("Nombre de mesures affichées", 30, 600, 150, key="dash_n")   # bornes fixes : le curseur ne se reinitialise plus quand la taille des donnees change
    w = d.tail(n)
    x = local(w["ts"])
    g1, g2 = st.columns(2)
    fig = go.Figure()
    for p, col in zip(PLACES, PLACE_COLORS):
        fig.add_trace(go.Scatter(x=x, y=w[f"dist_{p}"], name=f"Place {p}", line=dict(color=col, width=1.8)))
    fig.add_hline(y=SEUIL_CM, line_dash="dash", line_color=OCC, annotation_text=f"seuil {SEUIL_CM:.0f} cm")
    fig.update_layout(title="Distances mesurées (cm)", yaxis_title="cm")
    with g1, st.container(border=True):
        show(fig, "dash_dist")
    fig2 = go.Figure(go.Scatter(x=x, y=w["taux"], line_shape="hv", fill="tozeroy",
                                line=dict(color=OCC, width=1.8), fillcolor="rgba(229,72,77,.12)", name="Taux"))
    fig2.update_layout(title="Taux d'occupation (%)", yaxis=dict(range=[0, 105]))
    with g2, st.container(border=True):
        show(fig2, "dash_taux")
    if (w["gap_s"] > SESSION_GAP_S).any():
        st.caption("ℹ️ La fenêtre contient des interruptions de collecte (lignes droites entre deux sessions).")

    st.subheader("Dernières mesures reçues")
    if mode == "live" and last_id is not None:
        prev = st.session_state.get("seen_entry_id")
        st.session_state["seen_entry_id"] = int(last_id)
        if prev is not None:
            new_n = int((d["entry_id"] > prev).sum())
            st.caption(f"🆕 {new_n} nouvelle(s) mesure(s) depuis la dernière actualisation." if new_n
                       else "Aucune nouvelle mesure depuis la dernière actualisation.")
    rep_ = info.get("report") or {}
    if mode == "live" and rep_.get("ecartees"):
        st.caption(f"ℹ️ {rep_['ecartees']} entrée(s) ThingSpeak écartée(s) au nettoyage sur {rep_['lignes_brutes']} "
                   f"(valeurs manquantes : {rep_['valeurs_manquantes']}, hors plage 0–400 cm : {rep_['hors_plage']}, doublons : {rep_['doublons']}).")
    table(recent_table(d))
    st.caption("Ordre chronologique : la dernière ligne correspond à l'état actuel des trois places.")

    if bundle:
        hs = horizons_of(bundle)
        ph = {h: predictions_latest(bundle, feat, h) for h in hs}
        fig = go.Figure()
        for p, col in zip(PLACES, PLACE_COLORS):
            fig.add_trace(go.Bar(name=f"Place {p}", x=[f"+{h} s" for h in hs], marker_color=col,
                                 y=[float(ph[h].loc[ph[h]["place"] == p, "p_occ"].iloc[0]) * 100 for h in hs]))
        fig.add_hline(y=50, line_dash="dot", line_color=MUTED)
        fig.update_layout(title="Prévisions IA : probabilité d'occupation par place selon l'horizon", barmode="group",
                          yaxis=dict(range=[0, 105], title="%"))
        with st.container(border=True):
            show(fig, "dash_multi")


def page_analyses(d, role):
    st.markdown("<div class='hdr'><h1>Analyses</h1></div>", unsafe_allow_html=True)
    dl = d.assign(local=local(d["ts"]))
    days = sorted(dl["local"].dt.date.unique())
    rng = st.date_input("Période", value=(days[0], days[-1]), min_value=days[0], max_value=days[-1])
    if isinstance(rng, tuple) and len(rng) == 2:
        dl = dl[(dl["local"].dt.date >= rng[0]) & (dl["local"].dt.date <= rng[1])]
    if dl.empty:
        st.warning("Aucune donnée sur cette période."); return
    sj = sejours(dl)
    c = st.columns(4)
    kpi(c[0], "Mesures", f"{len(dl):,}".replace(",", " "), f"{dl['session'].nunique()} sessions")
    kpi(c[1], "Taux d'occupation moyen", f"{dl['taux'].mean():.1f} %", "toutes places")
    kpi(c[2], "Séjours détectés", f"{len(sj)}", "arrivée → départ")
    kpi(c[3], "Durée médiane de séjour", fmt_dur(sj["duree_s"].median()) if len(sj) else "—", "")
    st.write("")

    g1, g2 = st.columns(2)
    occ = pd.DataFrame({"Place": [f"Place {p}" for p in PLACES], "Occupation (%)": [dl[f"occ_{p}"].mean() * 100 for p in PLACES]})
    fig = go.Figure(go.Bar(x=occ["Place"], y=occ["Occupation (%)"], marker_color=INK, text=occ["Occupation (%)"].round(1), textposition="outside"))
    fig.update_layout(title="Taux d'occupation par place", yaxis=dict(range=[0, 100]))
    with g1: show(fig, "an_occ")
    cnt = dl["taux"].round(0).value_counts(normalize=True).sort_index() * 100
    fig = go.Figure(go.Bar(x=[f"{int(round(k/100*3))} / 3 occupées" for k in cnt.index], y=cnt.values, marker_color=[LIBRE, AMBER, "#E57A3C", OCC][:len(cnt)]))
    fig.update_layout(title="Répartition du niveau de remplissage (% du temps)")
    with g2: show(fig, "an_fill")

    g3, g4 = st.columns(2)
    fig = go.Figure()
    for p, col in zip(PLACES, ["#12263A", "#0F9D8A", "#E8A317"]):
        fig.add_trace(go.Histogram(x=dl[f"dist_{p}"], name=f"Place {p}", opacity=.65, marker_color=col, nbinsx=40))
    fig.add_vline(x=SEUIL_CM, line_dash="dash", line_color=OCC)
    fig.update_layout(title="Distribution des distances (cm)", barmode="overlay")
    with g3: show(fig, "an_hist")
    if len(sj):
        fig = go.Figure(go.Histogram(x=sj["duree_s"].clip(upper=200), nbinsx=40, marker_color=LIBRE))
        fig.update_layout(title="Durée des séjours (s, tronquée à 200 s)")
        with g4: show(fig, "an_dur")

    hr = dl.assign(h=dl["local"].dt.hour).groupby("h")["taux"].mean()
    fig = go.Figure(go.Bar(x=hr.index, y=hr.values, marker_color=INK))
    fig.update_layout(title="Taux d'occupation moyen par heure (heure locale)", xaxis=dict(dtick=1, title="heure"), yaxis=dict(range=[0, 100]))
    show(fig, "an_hour")
    st.caption("Les données collectées couvrent quelques journées : le profil horaire est indicatif.")

    if role == "admin":
        st.download_button("⬇️ Exporter les données (CSV)", dl.drop(columns=["local"]).to_csv(index=False).encode(),
                           "smart_parking_export.csv", "text/csv",
                           on_click=lambda: audit("export_csv", st.session_state.get("user", "-"), f"{len(dl)} lignes"))
    else:
        st.caption("🔒 L'export des données brutes est réservé au rôle administrateur.")


def page_ia(d, bundle, status, horizon, info=None):
    info = info or {}
    st.markdown("<div class='hdr'><h1>Intelligence artificielle</h1></div>", unsafe_allow_html=True)
    if bundle is None:
        st.error(status); return
    try:
        metrics = json.loads((ART / "metrics.json").read_text())
    except (OSError, ValueError):
        metrics = None
    feat = features_of(d)
    t1, t2, t3, t4 = st.tabs(["Prédiction en direct", "Performances du modèle", "Détection d'anomalies", "Simulateur"])

    with t1:
        pred = predictions_latest(bundle, feat, horizon)
        st.caption(f"Probabilité que chaque place soit occupée dans {horizon} s, à partir de la dernière mesure "
                   f"({pred['ts'].iloc[0].tz_convert(LOCAL_TZ):%d/%m %H:%M:%S}).")
        fig = go.Figure(go.Bar(x=[f"Place {p}" for p in pred["place"]], y=pred["p_occ"] * 100,
                               marker_color=[OCC if v > .5 else LIBRE for v in pred["p_occ"]],
                               text=[f"{v*100:.0f} %" for v in pred["p_occ"]], textposition="outside"))
        fig.add_hline(y=50, line_dash="dot", line_color=MUTED)
        fig.update_layout(title=f"P(occupée) à +{horizon} s", yaxis=dict(range=[0, 110], title="%"))
        show(fig, "ia_pred")
        out = pd.DataFrame({"Place": pred["place"], "État actuel": np.where(pred["occ"] == 1, "Occupée", "Libre"),
                            "Distance (cm)": pred["dist"].round(1), f"P(occupée à +{horizon}s)": (pred["p_occ"] * 100).round(0).astype(int).astype(str) + " %",
                            "Prédiction": np.where(pred["p_occ"] > .5, "Occupée", "Libre")})
        table(out)

    with t2:
        if not metrics:
            st.warning("metrics.json introuvable.")
        else:
            m = metrics["horizons"][str(horizon)]
            st.markdown(f"**Meilleur modèle (validation croisée temporelle) : {m['best']}** · "
                        f"entraînement {m['n_train']} lignes · test {m['n_test']} lignes (chronologique 80/20)")
            rows = []
            for name, r in m["table"].items():
                rows.append({"Modèle": name, "F1 (CV)": r["cv_f1"], "Accuracy": r["accuracy"], "Précision": r["precision"],
                             "Rappel": r["recall"], "F1 (test)": r["f1"], "AUC": r["auc"]})
            b = m["baseline"]
            rows.append({"Modèle": "Baseline (persistance)", "F1 (CV)": None, "Accuracy": b["accuracy"], "Précision": b["precision"],
                         "Rappel": b["recall"], "F1 (test)": b["f1"], "AUC": None})
            table(pd.DataFrame(rows).round(3))
            g1, g2 = st.columns(2)
            cm = np.array(m["cm"])
            fig = go.Figure(go.Heatmap(z=cm, x=["Libre", "Occupée"], y=["Libre", "Occupée"], colorscale="Blues",
                                       text=cm, texttemplate="%{text}", showscale=False))
            fig.update_layout(title="Matrice de confusion (test)", xaxis_title="Prédit", yaxis_title="Réel", yaxis_autorange="reversed")
            with g1: show(fig, "ia_cm")
            imp = pd.Series(m["importance"]).sort_values()
            fig = go.Figure(go.Bar(x=imp.values, y=imp.index, orientation="h", marker_color=INK))
            fig.update_layout(title="Importance des variables (permutation)")
            with g2: show(fig, "ia_imp")
            hs = [str(h) for h in horizons_of(bundle)]
            fig = go.Figure()
            fig.add_trace(go.Bar(name="Baseline", x=[f"+{h} s" for h in hs], y=[metrics["horizons"][h]["baseline"]["f1"] for h in hs], marker_color="#B8C4D0"))
            fig.add_trace(go.Bar(name="Modèle IA", x=[f"+{h} s" for h in hs], y=[metrics["horizons"][h]["table"][metrics["horizons"][h]["best"]]["f1"] for h in hs], marker_color=LIBRE))
            fig.update_layout(title="F1-score : IA vs baseline selon l'horizon", barmode="group", yaxis=dict(range=[0, 1]))
            show(fig, "ia_vs")
            st.caption("Les données proviennent d'un simulateur ESP32 (Wokwi) : les performances reflètent la dynamique simulée, "
                       "pas un parking réel. Plus l'horizon est long (120 s, 300 s), plus le gain sur la baseline devient faible.")

    with t3:
        an = anomalies_of(bundle, feat)
        flagged = an[an["anomalie"]]
        saut = flagged[flagged["abs_delta"] >= JUMP_CM]
        aberr = flagged[flagged["abs_delta"] < JUMP_CM]
        gaps = d[d["gap_s"] > SESSION_GAP_S]
        rules = detect_rule_anomalies(info.get("raw"), d)
        pan, blo, cli = rules["panne"], rules["bloque"], rules["clignote"]

        c = st.columns(3)
        kpi(c[0], "Anomalies de mesure (IA)", str(len(flagged)), f"sur {len(an)} mesures")
        kpi(c[1], "Interruptions de collecte", str(len(gaps)), f"trous > {SESSION_GAP_S} s")
        kpi(c[2], "Plus longue interruption", fmt_dur(gaps["gap_s"].max()) if len(gaps) else "—", "")
        c = st.columns(3)
        kpi(c[0], "Capteurs en panne", str(len(pan)), "épisodes (valeur absente / hors plage)", "🛠️", "occ")
        kpi(c[1], "Capteurs bloqués", str(len(blo)), f"valeur figée > {STUCK_MIN_S // 60} min", "🧊", "blue")
        kpi(c[2], "Places qui clignotent", str(len(cli)), f"≥ {FLICKER_MIN_CHANGES} changements / {FLICKER_WINDOW_S} s", "💡", "warn")
        st.write("")

        st.markdown("**Synthèse des 6 types d'anomalies**")
        table(pd.DataFrame([
            {"#": 1, "Anomalie": "Saut brusque de distance", "Méthode": f"Isolation Forest (|variation| ≥ {JUMP_CM:.0f} cm)", "Détections": len(saut)},
            {"#": 2, "Anomalie": "Valeur aberrante", "Méthode": "Isolation Forest (autres cas)", "Détections": len(aberr)},
            {"#": 3, "Anomalie": f"Trou de connexion (> {SESSION_GAP_S} s)", "Méthode": "Intervalle entre mesures", "Détections": len(gaps)},
            {"#": 4, "Anomalie": "Capteur en panne", "Méthode": "Règle : valeur absente ou hors 0–400 cm", "Détections": len(pan)},
            {"#": 5, "Anomalie": "Capteur bloqué", "Méthode": f"Règle : valeur figée ≥ {STUCK_MIN_S} s, autres capteurs actifs", "Détections": len(blo)},
            {"#": 6, "Anomalie": "Place qui clignote", "Méthode": f"Règle : ≥ {FLICKER_MIN_CHANGES} changements d'état en {FLICKER_WINDOW_S} s", "Détections": len(cli)},
        ]))
        if info.get("raw") is None:
            st.caption("Export brut indisponible : la détection de panne de capteur est désactivée.")

        fig = go.Figure()
        ok = an[~an["anomalie"]]
        fig.add_trace(go.Scattergl(x=ok["dist"], y=ok["abs_delta"], mode="markers", name="Normal", marker=dict(size=4, color="#B8C4D0")))
        fig.add_trace(go.Scattergl(x=flagged["dist"], y=flagged["abs_delta"], mode="markers", name="Anomalie", marker=dict(size=8, color=OCC)))
        fig.update_layout(title="Isolation Forest : distance vs variation", xaxis_title="distance (cm)", yaxis_title="|variation| (cm)")
        show(fig, "ia_an")

        def ep_table(df, cols):
            t = df.copy()
            for k in ("debut", "fin"):
                t[k] = local(t[k]).dt.strftime("%d/%m %H:%M:%S")
            if "duree_s" in t:
                t["duree_s"] = t["duree_s"].map(fmt_dur)
            if "distance_cm" in t:
                t["distance_cm"] = t["distance_cm"].round(1)
            table(t.rename(columns=cols))

        if len(flagged):
            st.markdown("**Mesures anormales (Isolation Forest) : les 50 plus atypiques**")
            t = flagged[["ts", "place", "dist", "delta", "score"]].copy()
            t["ts"] = local(t["ts"]).dt.strftime("%d/%m %H:%M:%S")
            table(t.sort_values("score").head(50).round(2).rename(columns={"ts": "Heure", "place": "Place", "dist": "Distance", "delta": "Variation", "score": "Score"}))
        if len(gaps):
            st.markdown("**Trous de connexion**")
            g_ = gaps[["ts", "gap_s"]].rename(columns={"ts": "fin"}).assign(debut=lambda x: x["fin"] - pd.to_timedelta(x["gap_s"], unit="s"))
            g_["gap_s"] = g_["gap_s"].map(fmt_dur)
            ep_table(g_[["debut", "fin", "gap_s"]], {"debut": "Début", "fin": "Fin", "gap_s": "Durée"})
        if len(pan):
            st.markdown("**Capteurs en panne**")
            ep_table(pan, {"place": "Place", "debut": "Début", "fin": "Fin", "n": "Mesures", "cause": "Cause"})
        if len(blo):
            st.markdown("**Capteurs bloqués**")
            ep_table(blo, {"place": "Place", "debut": "Début", "fin": "Fin", "duree_s": "Durée", "n": "Mesures", "distance_cm": "Distance figée (cm)"})
        if len(cli):
            st.markdown("**Places qui clignotent**")
            ep_table(cli, {"place": "Place", "debut": "Début", "fin": "Fin", "changements": "Changements d'état"})
        if metrics:
            a = metrics["anomaly"]
            st.caption(f"Évaluation d'Isolation Forest sur anomalies injectées : rappel {a['recall']:.0%}, précision {a['precision']:.0%}, "
                       f"fausses alertes sur données réelles {a['taux_fausses_alertes_reel']:.1%}. "
                       "Les 3 règles (panne, bloqué, clignotement) sont déterministes, sans modèle.")

    with t4:
        st.caption("Simulez une situation et observez la prédiction (mode démonstration).")
        c1, c2, c3 = st.columns(3)
        dist = c1.slider("Distance actuelle (cm)", 3.0, 80.0, 35.0, 0.5)
        lag = c1.slider("Distance précédente (cm)", 3.0, 80.0, 42.0, 0.5)
        dt = c2.slider("Délai entre mesures (s)", 5, 60, 20)
        tis = c2.slider("Durée dans l'état actuel (s)", 0, 300, 20)
        autres = c3.slider("Autres places occupées", 0, 2, 1)
        occ = int(dist < SEUIL_CM)
        taux = (occ + autres) / 3 * 100
        row = pd.DataFrame([{"dist": dist, "occ": occ, "dist_lag1": lag, "delta": dist - lag, "dt": dt,
                             "vitesse": (dist - lag) / dt, "dist_mean3": (dist + lag) / 2, "dist_std3": abs(dist - lag) / np.sqrt(2),
                             "time_in_state_s": tis, "autres_occ": autres, "taux": taux, "taux_lag1": taux}])[FEATURES]
        cols = st.columns(len(horizons_of(bundle)))
        for h, col in zip(horizons_of(bundle), cols):
            p = bundle["models"][h].predict_proba(row)[:, 1][0]
            kpi(col, f"Occupée à +{h} s", f"{p*100:.0f} %", "OCCUPÉE" if p > .5 else "LIBRE")


def page_securite(bundle, status, cfg):
    st.markdown("<div class='hdr'><h1>Sécurité & conformité</h1></div>", unsafe_allow_html=True)
    users = load_users() or {}
    integrity = bundle is not None
    broker = f"{cfg.get('mqtt_broker')}:{cfg.get('mqtt_port')}"
    has_key = bool(cfg.get("thingspeak_read_key"))
    retention = int(cfg.get("retention_days", 90))
    icon = {"ok": "✅", "warn": "⚠️", "crit": "❌"}

    def block(title, checks):
        st.subheader(title)
        for k, t, dsc in checks:
            st.markdown(f'<div class="alert {k}"><b>{icon[k]} {t}</b> — {dsc}</div>', unsafe_allow_html=True)

    block("Application (vérifié à l'exécution)", [
        ("ok" if users else "crit", "Authentification", f"{len(users)} compte(s), mots de passe hashés PBKDF2-SHA256 (200 000 itérations + sel)"),
        ("ok", "Contrôle d'accès (RBAC)", "Rôles admin / viewer : export, journal d'audit et page Sécurité réservés à l'admin"),
        ("ok", "Anti brute-force", f"Verrouillage {LOCK_SECONDS // 60} min après {MAX_FAILS} échecs"),
        ("ok" if integrity else "crit", "Intégrité du modèle", "SHA-256 vérifié avant chargement" if integrity else status),
        ("ok", "Transport ThingSpeak", "HTTPS avec vérification du certificat TLS"),
        ("ok" if has_key else "warn", "Canal ThingSpeak privé",
         "Lecture avec Read API Key (canal privé)" if has_key else
         "Aucune Read API Key configurée : la lecture temps réel ne fonctionne que si le canal est public"),
        ("ok" if (os.environ.get("THINGSPEAK_READ_KEY") or (SEC / "config.json").exists()) else "warn", "Gestion des secrets",
         "Clés API hors du code source (variables d'environnement / .env / fichier privé)"),
        ("ok", "Moindre privilège", "L'application ne détient ni la clé AES ni les identifiants MQTT : elle ne fait que lire ThingSpeak"),
    ])

    block("Chaîne IoT (configuration documentée — non vérifiable depuis l'application)", [
        ("ok", "Liaison ESP32 → broker MQTT", f"{broker} : TLS avec vérification du certificat (CA racine embarquée dans l'ESP32) + authentification utilisateur/mot de passe"),
        ("ok", "Contrôle d'accès MQTT (ACL)", "Compte ESP32 limité à la publication dans parking/ ; compte Python en lecture seule"),
        ("ok", "Chiffrement applicatif", "AES-256-GCM (nonce 12 o + chiffré + tag 16 o) par-dessus TLS : confidentialité et authenticité de chaque message"),
        ("ok", "Secrets de la chaîne", "secrets.h (ESP32) et .env (passerelle) exclus de Git via .gitignore"),
        ("warn", "Anti-rejeu", "Les champs seq et ts sont émis par l'ESP32 mais ne sont pas vérifiés par la passerelle : un paquet valide rejoué serait accepté"),
        ("warn", "Rétention des données", f"Politique : {retention} jours sur ThingSpeak ; la suppression est manuelle (non automatisée)"),
        ("ok", "Vie privée", "Aucune donnée personnelle : distances et états uniquement (pas de plaque, pas d'image)"),
    ])

    st.subheader("Tests de sécurité et de robustesse (rapport §8)")
    table(pd.DataFrame([
        {"Test": "TLS avec CA de confiance", "Résultat attendu": "Connexion TLS réussie", "Statut": "PASS"},
        {"Test": "TLS avec CA non fiable", "Résultat attendu": "Échec de vérification du certificat", "Statut": "PASS"},
        {"Test": "Publication ESP32 hors de parking/", "Résultat attendu": "Refusée par le broker", "Statut": "PASS"},
        {"Test": "Publication avec le compte Python (lecture seule)", "Résultat attendu": "Refusée par le broker", "Statut": "PASS"},
        {"Test": "Mot de passe MQTT erroné", "Résultat attendu": "Not authorized", "Statut": "PASS"},
        {"Test": "Coupure Wi-Fi", "Résultat attendu": "Reconnexion automatique", "Statut": "PASS"},
        {"Test": "Coupure MQTT", "Résultat attendu": "Reconnexion, reprise de la télémétrie", "Statut": "PASS"},
        {"Test": "Panne du capteur 2", "Résultat attendu": "État UNKNOWN, distance null, autres places normales", "Statut": "PASS"},
    ]))
    st.caption("Validation fonctionnelle dans les conditions testées : ce n'est pas un test d'intrusion complet.")

    st.subheader("Comptes")
    table(pd.DataFrame([{"Identifiant": u, "Rôle": v["role"]} for u, v in users.items()]))
    st.subheader("Journal d'audit (100 derniers événements)")
    p = SEC / "audit.log"
    if p.exists():
        rows = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()[-100:] if l.strip()]
        table(pd.DataFrame(rows).iloc[::-1].rename(columns={"ts": "Horodatage (UTC)", "user": "Utilisateur", "event": "Événement", "detail": "Détail"}))
    else:
        st.info("Journal vide.")


def page_about():
    st.markdown("<div class='hdr'><h1>Architecture du système</h1></div>", unsafe_allow_html=True)
    st.markdown("""
**Chaîne AIoT de bout en bout**

`3 capteurs HC-SR04 + ESP32 (Wokwi)` → **MQTT sur TLS (8883) + AES-256-GCM** (`parking/+/telemetry`) → `Passerelle Python (déchiffrement + validation)` → **HTTPS** → `ThingSpeak (canal privé)` → `Notebook IA (Colab)` → `Application Streamlit`

| Couche | Rôle |
|---|---|
| Edge (ESP32) | Mesure, seuil 20 cm, LEDs vert/rouge, JSON chiffré AES-256-GCM publié toutes les 5 s (capteur en panne → `UNKNOWN`) |
| Passerelle | Connexion TLS + compte MQTT en lecture seule, déchiffrement AES-GCM, validation des messages, limitation à 1 envoi / 16 s vers ThingSpeak |
| Cloud | Stockage ThingSpeak (7 champs, canal privé, rétention 90 jours) |
| IA | Prédiction d'occupation (Random Forest / Gradient Boosting) à +20/60/120/300 s, détection d'anomalies : Isolation Forest + règles (capteur en panne, bloqué, place qui clignote, trou > 120 s) |
| Visualisation | Cette application : temps réel, analyses, alertes |
| Sécurité | Login hashé, RBAC, audit, intégrité du modèle, HTTPS ; MQTT TLS + ACL, AES-256-GCM, secrets hors du code (.env / secrets.h) |
""")


# ===================================================================== main
def render_data_page(page, source, cfg, bundle, status, horizon, role):
    """Pages qui dependent des mesures. Executee seule (fragment) a chaque actualisation automatique :
    le menu, l'authentification et le chargement du modele ne sont pas rejoues."""
    d, mode, info = get_data(source, cfg, force=st.session_state.pop("force_sync", False))
    live_banner(info, mode)
    if page == "Tableau de bord":
        page_dashboard(d, mode, bundle, horizon, info)
    elif page == "Analyses":
        page_analyses(d, role)
    else:
        page_ia(d, bundle, status, horizon, info)


def make_fragment(fn, run_every):
    deco = getattr(st, "fragment", None) or getattr(st, "experimental_fragment", None)
    if deco is None:
        return None
    try:
        return deco(run_every=run_every)(fn)
    except TypeError:                       # tres ancienne version sans run_every
        return None


def main():
    login_gate()
    user, role = st.session_state["user"], st.session_state["role"]
    cfg = load_config()
    bundle, status = load_bundle()
    poll_s = adaptive_poll_s(cfg)

    with st.sidebar:
        st.markdown('<div class="brand"><div class="bl">🅿️</div><div><div class="bt">Smart Parking</div>'
                    '<div class="bs">AIoT · M2 SDIA 2026/27</div></div></div>', unsafe_allow_html=True)
        st.caption(f"Connecté : **{user}** ({role})")
        pages = ["Tableau de bord", "Analyses", "Intelligence artificielle", "Architecture"] + (["Sécurité"] if role == "admin" else [])
        page = st.radio("Navigation", pages, label_visibility="collapsed")
        st.divider()
        source = st.radio("Source de données", [SRC_CSV, SRC_LIVE])
        horizon = st.selectbox("Horizon de prédiction (s)", horizons_of(bundle) if bundle else [60], index=1 if bundle else 0)
        live = source == SRC_LIVE
        auto = st.toggle("Actualisation automatique", value=True, key="auto_refresh", disabled=not live)
        if live:
            st.caption(f"ThingSpeak interrogé toutes les {poll_s} s (≈ la moitié de la cadence d'enregistrement)"
                       if auto else "Actualisation automatique désactivée")
            if st.button("🔄 Actualiser maintenant"):
                st.session_state["force_sync"] = True
        st.divider()
        if st.button("Se déconnecter"):
            audit("logout", user)
            for k in ("user", "role"): st.session_state.pop(k, None)
            st.rerun()

    if page in ("Tableau de bord", "Analyses", "Intelligence artificielle"):
        args = (page, source, cfg, bundle, status, horizon, role)
        frag = make_fragment(render_data_page, poll_s) if (live and auto) else None
        if frag is not None:
            frag(*args)                     # se rafraichit seul toutes les poll_s secondes, sans bloquer le script
        else:
            render_data_page(*args)
            if live and auto:               # repli : Streamlit trop ancien pour st.fragment(run_every=...)
                time.sleep(poll_s)
                st.rerun()
    elif page == "Sécurité":
        page_securite(bundle, status, cfg)
    else:
        page_about()


main()
