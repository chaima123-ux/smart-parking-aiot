
import json
import ssl
import paho.mqtt.client as mqtt
import requests
import time
import os
import threading
import math

from dotenv import load_dotenv
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# =====================================================
# 1. CONFIGURATION DE LA SECURITE
# =====================================================

load_dotenv()

AES_KEY_HEX = os.getenv("AES_KEY", "")

try:
    AES_KEY = bytes.fromhex(AES_KEY_HEX)
except ValueError:
    raise ValueError("AES_KEY must be valid hexadecimal")

if len(AES_KEY) != 32:
    raise ValueError("AES_KEY must contain 64 hexadecimal characters")

aesgcm = AESGCM(AES_KEY)


# =====================================================
# 2. CONFIGURATION MQTT
# =====================================================

BROKER = "broker.mqtty.com"
PORT = 8883

USERNAME = os.getenv("MQTT_USERNAME")
PASSWORD = os.getenv("MQTT_PASSWORD")

TOPIC = "parking/+/telemetry"


# =====================================================
# 3. CONFIGURATION THINGSPEAK
# =====================================================

THINGSPEAK_URL = "https://api.thingspeak.com/update"

THINGSPEAK_API_KEY = os.getenv("THINGSPEAK_API_KEY")

if not all([USERNAME, PASSWORD, THINGSPEAK_API_KEY]):
    raise ValueError("Missing security credentials in .env file")

# Intervalle minimum entre deux envois reussis
INTERVALLE_THINGSPEAK = 16

# Delai avant une nouvelle tentative apres un echec
DELAI_REESSAI = 5

print("Configuration de securite chargee avec succes !")


# =====================================================
# 4. VARIABLES DE SYNCHRONISATION
# =====================================================

# Cycle MQTT actuellement en cours de reception
batch_seq = None

# Donnees des trois places du cycle actuel
batch_places = {}

# Dernier cycle complet deja traite
dernier_seq_termine = None

# Dernier snapshot complet en attente d'envoi
pending_snapshot = None

# Date du dernier envoi reussi
dernier_envoi = 0

# Date de la derniere tentative echouee
derniere_tentative = 0

# Protection des variables partagees
lock = threading.Lock()


# =====================================================
# 5. ENVOI DES DONNEES VERS THINGSPEAK
# =====================================================

def envoyer_vers_thingspeak(etats, distances):

    places_occupees = etats.count("OCCUPEE")

    taux_occupation = (places_occupees / 3) * 100

    donnees = {
        "api_key": THINGSPEAK_API_KEY,

        # Etats des trois places
        "field1": 1 if etats[0] == "OCCUPEE" else 0,
        "field2": 1 if etats[1] == "OCCUPEE" else 0,
        "field3": 1 if etats[2] == "OCCUPEE" else 0,

        # Distances des trois places
        "field4": distances[0],
        "field5": distances[1],
        "field6": distances[2],

        # Taux global d'occupation
        "field7": taux_occupation
    }

    try:

        reponse = requests.post(
            THINGSPEAK_URL,
            data=donnees,
            timeout=10
        )

        reponse.raise_for_status()

        entry_id = reponse.text.strip()

        # ThingSpeak retourne un Entry ID positif
        if entry_id.isdigit() and int(entry_id) > 0:

            print("\n================================")
            print("ThingSpeak : ENVOI REUSSI !")
            print("Entry ID :", entry_id)
            print("Etats :", etats)
            print("Distances :", distances)
            print("Taux d'occupation :", taux_occupation, "%")
            print("================================")

            return True

        print("\nThingSpeak : envoi refuse")
        print("Reponse :", entry_id)

        return False

    except requests.RequestException as e:

        print("\nErreur ThingSpeak :", e)

        return False


# =====================================================
# 6. GESTION DES SNAPSHOTS EN ATTENTE
# =====================================================

def envoyer_snapshot_en_attente():

    global pending_snapshot
    global dernier_envoi
    global derniere_tentative

    # Verifier la disponibilite du snapshot
    with lock:

        if pending_snapshot is None:
            return

        temps_actuel = time.time()

        # Respecter l'intervalle ThingSpeak
        if temps_actuel - dernier_envoi < INTERVALLE_THINGSPEAK:
            return

        # Eviter les tentatives trop frequentes apres un echec
        if temps_actuel - derniere_tentative < DELAI_REESSAI:
            return

        # Copier le snapshot avant l'envoi
        snapshot = pending_snapshot.copy()

        # Retirer temporairement le snapshot
        pending_snapshot = None

        # Memoriser l'heure de tentative
        derniere_tentative = temps_actuel

    print("\nEnvoi du snapshot vers ThingSpeak...")
    print("Cycle :", snapshot["seq"])

    # Effectuer l'envoi hors du verrou
    succes = envoyer_vers_thingspeak(
        snapshot["etats"],
        snapshot["distances"]
    )

    with lock:

        if succes:

            # Memoriser uniquement un envoi reussi
            dernier_envoi = time.time()

            print("Snapshot du cycle", snapshot["seq"], "envoye.")

        else:

            print("Echec : conservation du snapshot.")

            # Restaurer le snapshot seulement si aucun
            # snapshot plus recent n'est deja en attente
            if (
                pending_snapshot is None
                or snapshot["seq"] > pending_snapshot["seq"]
            ):

                pending_snapshot = snapshot

                print(
                    "Snapshot du cycle",
                    snapshot["seq"],
                    "conserve pour une nouvelle tentative."
                )


# =====================================================
# 7. THREAD DE SURVEILLANCE THINGSPEAK
# =====================================================

def surveillance_thingspeak():

    print("Surveillance periodique ThingSpeak activee.")

    while True:

        time.sleep(1)

        try:

            envoyer_snapshot_en_attente()

        except Exception as e:

            print("Erreur dans le thread ThingSpeak :", e)


# =====================================================
# 8. CONNEXION MQTT
# =====================================================

def on_connect(client, userdata, flags, reason_code, properties):

    if reason_code == 0:

        print("\nConnexion MQTT reussie !")

        print("Abonnement au topic :", TOPIC)

        client.subscribe(TOPIC)

    else:

        print("Erreur de connexion MQTT :", reason_code)


# =====================================================
# 9. RECEPTION ET SYNCHRONISATION MQTT
# =====================================================

def on_message(client, userdata, message):

    global batch_seq
    global batch_places
    global pending_snapshot
    global dernier_seq_termine

    try:

        # -------------------------------------------------
        # 9.1 Reception du message chiffre
        # -------------------------------------------------

        payload = message.payload

        # AES-GCM : nonce (12 octets) + ciphertext + tag (16)
        if len(payload) < 28:

            print("Message AES invalide : paquet trop court")

            return

        # Extraction du nonce
        nonce = payload[:12]

        # Extraction du texte chiffre et du tag
        ciphertext_and_tag = payload[12:]

        # -------------------------------------------------
        # 9.2 Dechiffrement AES-256-GCM
        # -------------------------------------------------

        try:

            plaintext = aesgcm.decrypt(
                nonce,
                ciphertext_and_tag,
                None
            )

            data = json.loads(
                plaintext.decode("utf-8")
            )

        except Exception:

            print("Erreur : echec du dechiffrement AES")

            return

        # -------------------------------------------------
        # 9.3 Extraction des donnees
        # -------------------------------------------------

        space_id = str(data.get("space_id", ""))

        # Verification du format de space_id
        if not space_id or space_id[-1] not in ["1", "2", "3"]:

            print("Numero de place invalide")

            return

        numero = int(space_id[-1])

        etat = data.get("state")

        distance = data.get("distance_cm")

        seq = data.get("seq")

        # Verification de l'etat
        if etat not in ["OCCUPEE", "LIBRE"]:

            print("Etat invalide")

            return

        # Verification des donnees obligatoires
        if distance is None or seq is None:

            print("Donnees incompletes")

            return

        # Conversion et validation des valeurs
        try:

            distance = float(distance)
            seq = int(seq)

        except (ValueError, TypeError):

            print("Distance ou numero de cycle invalide")

            return

        if not math.isfinite(distance) or distance < 0 or seq < 0:

            print("Valeurs numeriques invalides")

            return

        # -------------------------------------------------
        # 9.4 Affichage du message recu
        # -------------------------------------------------

        print("\nNouvelle donnee MQTT dechiffree")
        print("--------------------------------")
        print("Topic :", message.topic)
        print("Cycle :", seq)
        print("Place :", numero)
        print("Etat :", etat)
        print("Distance :", distance, "cm")
        print("--------------------------------")

        # -------------------------------------------------
        # 9.5 Synchronisation des cycles MQTT
        # -------------------------------------------------

        with lock:

            # Ignorer les cycles deja termines
            if (
                dernier_seq_termine is not None
                and seq <= dernier_seq_termine
            ):

                print(
                    "Cycle ancien ou deja traite ignore :",
                    seq
                )

                return

            # Premier cycle recu
            if batch_seq is None:

                batch_seq = seq

            # Detection d'un nouveau cycle
            elif seq != batch_seq:

                # Ignorer un ancien cycle
                if seq < batch_seq:

                    print("Ancien cycle ignore :", seq)

                    return

                print("\nNouveau cycle detecte :", seq)

                if len(batch_places) < 3:

                    print(
                        "Cycle precedent incomplet : abandon."
                    )

                # Commencer le nouveau cycle
                batch_seq = seq

                batch_places = {}

            # -------------------------------------------------
            # 9.6 Stockage des donnees de la place
            # -------------------------------------------------

            batch_places[numero] = {

                "state": etat,

                "distance": distance
            }

            print(
                "Places recues :",
                sorted(batch_places.keys())
            )

            # -------------------------------------------------
            # 9.7 Verification du snapshot complet
            # -------------------------------------------------

            if len(batch_places) == 3:

                etats = [

                    batch_places[i]["state"]

                    for i in [1, 2, 3]

                ]

                distances = [

                    batch_places[i]["distance"]

                    for i in [1, 2, 3]

                ]

                print("\n================================")
                print("SNAPSHOT COMPLET")
                print("Cycle :", batch_seq)
                print("Etats :", etats)
                print("Distances :", distances)
                print("================================")

                # -------------------------------------------------
                # 9.8 Enregistrement du snapshot en attente
                # -------------------------------------------------

                pending_snapshot = {

                    "seq": batch_seq,

                    "etats": etats.copy(),

                    "distances": distances.copy()

                }

                # Memoriser le dernier cycle termine
                dernier_seq_termine = batch_seq

                print(
                    "Snapshot du cycle",
                    dernier_seq_termine,
                    "enregistre en attente."
                )

                # -------------------------------------------------
                # 9.9 Reinitialisation du cycle MQTT
                # -------------------------------------------------

                batch_seq = None

                batch_places = {}


    except Exception as e:

        print("Erreur de traitement MQTT :", e)


# =====================================================
# 10. CREATION DU CLIENT MQTT
# =====================================================

client = mqtt.Client(

    callback_api_version=mqtt.CallbackAPIVersion.VERSION2,

    client_id="smart_parking_backend_01"

)

# Authentification MQTT
client.username_pw_set(
    USERNAME,
    PASSWORD
)

# Connexion securisee TLS
client.tls_set(
    tls_version=ssl.PROTOCOL_TLS_CLIENT
)

# Association des callbacks
client.on_connect = on_connect

client.on_message = on_message


# =====================================================
# 11. LANCEMENT DU SYSTEME
# =====================================================

# Demarrer le thread de surveillance ThingSpeak
thread = threading.Thread(

    target=surveillance_thingspeak,

    daemon=True

)

thread.start()

print("\nConnexion au broker MQTT avec TLS...")

try:

    # Connexion au broker
    client.connect(
        BROKER,
        PORT,
        60
    )

    # Ecoute continue des messages MQTT
    client.loop_forever()

except KeyboardInterrupt:

    print("\nArret demande par l'utilisateur.")

except Exception as e:

    print("\nErreur MQTT :", e)

finally:

    client.disconnect()

    print("Deconnexion MQTT.")
