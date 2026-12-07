# Smart Parking AIoT

Surveillance intelligente de places de stationnement :
**ESP32 (Wokwi) → MQTT/TLS + AES-256-GCM → Passerelle Python → ThingSpeak → IA (scikit-learn) → Dashboard Streamlit**

Projet du module AIoT — Master 2 SDIA, Université Abdelhamid Mehri – Constantine 2 (NTIC / IFA), 2026–2027.

**Auteures :** Guembour Chaima, Zaibet Wahiba, Karroute Douaa
**Encadrant :** Dr. Adil CHEKATI

---

## Fonctionnalités

- 3 places surveillées (capteur HC-SR04 + LED verte/rouge), occupée si distance < 20 cm ; capteur en panne → `UNKNOWN`.
- MQTT sur TLS (port 8883, certificat vérifié, ACL par compte) + chiffrement applicatif AES-256-GCM.
- Passerelle Python : déchiffrement, validation, regroupement des 3 places par cycle (`seq`), envoi à ThingSpeak, reprise après échec.
- IA : prédiction d'occupation à +20/60/120/300 s (Random Forest) et détection de 6 types d'anomalies (Isolation Forest + règles).
- Dashboard Streamlit sécurisé : login (PBKDF2-SHA256), rôles `admin`/`viewer`, verrouillage après 5 échecs, journal d'audit.

## Architecture du dépôt

```
.
├── firmware/
│   ├── sketch.ino              # Firmware ESP32 (Wokwi)
│   ├── secrets.example.h       # Modèle ; copier en secrets.h
│   └── (secrets.h)             # NON versionné
├── gateway/
│   └── mqtt_backend.py         # Passerelle MQTT -> ThingSpeak
├── notebook/
│   └── AIoT_SmartParking_Model_Colab.ipynb   # Entraînement + évaluation
├── parking_core.py             # Prétraitement / features (partagé notebook + app)
├── app.py                      # Dashboard Streamlit
├── artifacts/                  # Modèle .joblib + .sha256 + metrics.json (générés)
├── security/                   # users.json, config.json, audit.log (générés, non versionnés)
├── .env.example                # Modèle ; copier en .env
└── .gitignore
```

## Installation

Prérequis : Python 3.10+.

```bash
git clone https://github.com/chaima123-ux/smart-parking-aiot.git
cd smart-parking-aiot

python -m venv venv
# Windows : venv\Scripts\activate      |  Linux/Mac : source venv/bin/activate

pip install paho-mqtt requests python-dotenv cryptography streamlit plotly pandas scikit-learn joblib
```

## Configuration des secrets

Les secrets ne sont **jamais** dans le code ni dans Git.

1. **Passerelle et dashboard** : `cp .env.example .env` puis remplir (`AES_KEY`, `MQTT_USERNAME`, `MQTT_PASSWORD`, `THINGSPEAK_API_KEY`, `THINGSPEAK_CHANNEL`, `THINGSPEAK_READ_KEY`).
2. **ESP32** : copier `firmware/secrets.example.h` en `firmware/secrets.h` (Wi-Fi, compte MQTT, même clé AES que `AES_KEY`).

## Exécution

**1. Firmware** — ouvrir `firmware/sketch.ino` dans Wokwi (ESP32) avec `secrets.h`, lancer la simulation (mode « simulation intelligente » ou capteurs réels).

**2. Passerelle**
```bash
python gateway/mqtt_backend.py
```

**3. Modèles IA** — exécuter `notebook/AIoT_SmartParking_Model_Colab.ipynb` sur Google Colab ; copier le dossier `artifacts/` généré à la racine du projet.

**4. Dashboard**
```bash
streamlit run app.py
```
Au premier lancement, les comptes sont créés dans `security/` (voir le message dans la console / la page Sécurité).
Source de données : temps réel (ThingSpeak) ou historique (`feeds.csv`).

## Données

- `Smart_Parking_1M.csv` : jeu simulé de 1 000 000 mesures utilisé pour l'entraînement (non versionné car volumineux).
- `feeds.csv` : export du canal ThingSpeak (mesures réelles du prototype).
- Schéma : `field1-3` = états, `field4-6` = distances (cm), `field7` = taux d'occupation.

## Résultats (Random Forest, test chronologique)

| Horizon | Accuracy | F1 IA | F1 persistance | AUC |
|--------:|---------:|------:|---------------:|----:|
| +20 s | 0,916 | 0,910 | 0,791 | 0,969 |
| +60 s | 0,771 | 0,761 | 0,470 | 0,870 |
| +120 s | 0,754 | 0,738 | 0,321 | 0,838 |
| +300 s | 0,681 | 0,649 | 0,426 | 0,746 |

Isolation Forest : précision 0,959, rappel 0,858, F1 0,906 (anomalies injectées).
> Les modèles sont entraînés sur des données simulées : les scores ne sont pas transposables tels quels à un parking réel.

## Sécurité

TLS + vérification du certificat · ACL MQTT (ESP32 écriture seule, Python lecture seule) · AES-256-GCM · mots de passe PBKDF2-SHA256 (200 000 itérations) · SHA-256 du modèle vérifié avant `joblib.load` · secrets hors Git. Détails et tests dans le rapport.

## Vie privée

Aucune donnée personnelle (ni caméra, ni plaque). Canal ThingSpeak privé, rétention 90 jours.

## Vidéo de démonstration

[https://drive.google.com/file/d/1NLdt3w4_w-AMOs8eJoELIcHtIhEY6dcK/view?usp=sharing]

## Limites et perspectives

Évaluation sur un parking réel, vérification anti-rejeu (`seq`, `ts`), suppression automatique des données après 90 jours.
