
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include "secrets.h"
#include <mbedtls/gcm.h>
#include <esp_system.h>
#include <cstring>
#include <cstdlib>


// ================================
// Configuration des capteurs
// ================================

#define TRIG1 13
#define ECHO1 26

#define TRIG2 14
#define ECHO2 27

#define TRIG3 25
#define ECHO3 33

// ================================
// Configuration des LEDs
// ================================

// Place 1
#define LED_GREEN1 18
#define LED_RED1 19

// Place 2
#define LED_GREEN2 21
#define LED_RED2 22

// Place 3
#define LED_GREEN3 23
#define LED_RED3 32

const float SEUIL = 20.0;

// ================================
// Mode de fonctionnement
// ================================

// true  = Simulation intelligente
// false = Utilisation des vrais capteurs

const bool MODE_SIMULATION = true;

// ================================
// Configuration WiFi
// ================================

const char* WIFI_SSID = "Wokwi-GUEST";
const char* WIFI_PASSWORD = "";


// ================================
// Configuration MQTT
// ================================

const char* MQTT_BROKER = "broker.mqtty.com";
const int MQTT_PORT = 8883;



WiFiClientSecure espClient;

const char* root_ca = R"EOF(
-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----

)EOF";

PubSubClient mqtt(espClient);

unsigned long sequenceNumber = 0;
// AES-256 key (32 bytes)
uint8_t aesKey[32];

bool initialiserCleAES() {
  const char* keyHex = AES_KEY_HEX;

  if (strlen(keyHex) != 64) {
    Serial.println("Erreur: AES key must contain 64 hex characters");
    return false;
  }

  for (int i = 0; i < 32; i++) {
    char byteString[3] = {keyHex[i * 2], keyHex[i * 2 + 1], '\0'};
    char* endPtr;
    unsigned long value = strtoul(byteString, &endPtr, 16);

    if (*endPtr != '\0') {
      Serial.println("Erreur: invalid AES key");
      return false;
    }

    aesKey[i] = (uint8_t)value;
  }

  Serial.println("AES-256 key loaded successfully!");
  return true;
}


// ================================
// Chiffrement AES-256-GCM
// ================================

bool publierMessageChiffre(const char* topic, const String& plaintext) {

  const size_t nonceLen = 12;
  const size_t tagLen = 16;

  size_t dataLen = plaintext.length();
  size_t packetLen = nonceLen + dataLen + tagLen;

  // Génération d'un nonce aléatoire
  uint8_t nonce[nonceLen];
  esp_fill_random(nonce, nonceLen);

  // Allocation mémoire
  uint8_t* packet = (uint8_t*)malloc(packetLen);

  if (packet == nullptr) {
    Serial.println("Erreur allocation memoire AES !");
    return false;
  }

  // Le nonce est placé au début du paquet
  memcpy(packet, nonce, nonceLen);

  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);

  int ret = mbedtls_gcm_setkey(
    &ctx,
    MBEDTLS_CIPHER_ID_AES,
    aesKey,
    256
  );

  if (ret == 0) {

    ret = mbedtls_gcm_crypt_and_tag(
      &ctx,
      MBEDTLS_GCM_ENCRYPT,
      dataLen,
      nonce,
      nonceLen,
      nullptr,
      0,
      (const unsigned char*)plaintext.c_str(),
      packet + nonceLen,
      tagLen,
      packet + nonceLen + dataLen
    );
  }

  mbedtls_gcm_free(&ctx);

  if (ret != 0) {
    Serial.println("Erreur chiffrement AES !");
    free(packet);
    return false;
  }

  // Publication du paquet chiffré
  bool success = mqtt.publish(
    topic,
    packet,
    (unsigned int)packetLen
  );

  free(packet);

  return success;
}



// ================================
// Simulation intelligente
// ================================

enum EtatSimulation {
  LIBRE,
  APPROCHE,
  OCCUPEE,
  DEPART
};

struct PlaceSimulation {
  float distance;
  EtatSimulation etat;
  unsigned long prochainChangement;
};

// Trois places indépendantes
PlaceSimulation places[3];


// Générer une valeur décimale aléatoire
float valeurAleatoire(float min, float max) {

  int minimum = (int)(min * 10);
  int maximum = (int)(max * 10);

  return random(minimum, maximum + 1) / 10.0;
}


// Initialiser la simulation
void initialiserSimulation() {

  for (int i = 0; i < 3; i++) {

    // Distance initiale : place libre
    places[i].distance = valeurAleatoire(45.0, 60.0);

    places[i].etat = LIBRE;

    // Attendre avant l'arrivée d'une voiture
    places[i].prochainChangement =
      millis() + random(10000, 25000);
  }
}


// Faire évoluer une place
void actualiserSimulation(int numero) {

  PlaceSimulation &place = places[numero];

  unsigned long maintenant = millis();

  // Attendre le moment du prochain changement
  if (maintenant < place.prochainChangement) {
    return;
  }

  switch (place.etat) {

    // ----------------------------
    // PLACE LIBRE
    // ----------------------------

    case LIBRE:

      // Une voiture commence à approcher
      place.etat = APPROCHE;

      place.prochainChangement =
        maintenant + random(2000, 5000);

      Serial.println("Place " + String(numero + 1) +
                     " : une voiture approche");

      break;


    // ----------------------------
    // VOITURE EN APPROCHE
    // ----------------------------

    case APPROCHE:

      // La distance diminue progressivement
      place.distance -= valeurAleatoire(3.0, 8.0);

      if (place.distance < SEUIL) {

        // La voiture est maintenant garée
        place.distance = valeurAleatoire(5.0, 19.9);

        place.etat = OCCUPEE;

        // Durée aléatoire du stationnement
        place.prochainChangement =
          maintenant + random(15000, 40000);

        Serial.println("Place " + String(numero + 1) +
                       " : voiture garee");

      }
      else {

        place.prochainChangement =
          maintenant + random(2000, 5000);
      }

      break;


    // ----------------------------
    // VOITURE GARÉE
    // ----------------------------

    case OCCUPEE:

      // La voiture commence à quitter la place
      place.etat = DEPART;

      place.prochainChangement =
        maintenant + random(2000, 5000);

      Serial.println("Place " + String(numero + 1) +
                     " : depart de la voiture");

      break;


    // ----------------------------
    // VOITURE EN DEPART
    // ----------------------------

    case DEPART:

      // La distance augmente progressivement
      place.distance += valeurAleatoire(3.0, 8.0);

      if (place.distance >= 60.0) {

        // La voiture est suffisamment éloignée
        place.distance = valeurAleatoire(50.0, 60.0);

        place.etat = LIBRE;

        // Attendre avant une nouvelle arrivée
        place.prochainChangement =
          maintenant + random(10000, 25000);

        Serial.println("Place " + String(numero + 1) +
                       " : place liberee");

      }
      else {

        place.prochainChangement =
          maintenant + random(2000, 5000);
      }

      break;
  }
}


// Lire la distance simulée
float simulerDistance(int numero) {

  actualiserSimulation(numero);

  return places[numero].distance;
}


// Choisir entre simulation et vrais capteurs
float lireDistance(int numero, int trigPin, int echoPin) {

  if (MODE_SIMULATION) {
    return simulerDistance(numero - 1);
  }

  return mesurerDistance(trigPin, echoPin);
}


// ================================
// Mise à jour des LEDs
// ================================

void mettreAJourLED(int numero, float distance) {

  int ledVerte;
  int ledRouge;

  if (numero == 1) {
    ledVerte = LED_GREEN1;
    ledRouge = LED_RED1;
  }
  else if (numero == 2) {
    ledVerte = LED_GREEN2;
    ledRouge = LED_RED2;
  }
  else {
    ledVerte = LED_GREEN3;
    ledRouge = LED_RED3;
  }

  // Capteur en erreur
  if (distance < 0) {

    digitalWrite(ledVerte, LOW);
    digitalWrite(ledRouge, LOW);
  }

  // Place occupée
  else if (distance < SEUIL) {

    digitalWrite(ledVerte, LOW);
    digitalWrite(ledRouge, HIGH);
  }

  // Place libre
  else {

    digitalWrite(ledVerte, HIGH);
    digitalWrite(ledRouge, LOW);
  }
}


// ================================
// Mesure de distance réelle
// ================================

float mesurerDistance(int trigPin, int echoPin) {

  digitalWrite(trigPin, LOW);
  delayMicroseconds(2);

  digitalWrite(trigPin, HIGH);
  delayMicroseconds(10);

  digitalWrite(trigPin, LOW);

  long duree = pulseIn(echoPin, HIGH, 30000);

  if (duree == 0) {
    return -1;
  }

  return duree * 0.0343 / 2;
}


// ================================
// Connexion WiFi avec timeout
// ================================

bool connecterWiFi() {

  Serial.println("\n--- TEST CONNEXION WIFI ---");

  WiFi.disconnect(true);
  delay(1000);

  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);

  Serial.println("Connexion a Wokwi-GUEST...");

  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  int tentatives = 0;

  while (WiFi.status() != WL_CONNECTED && tentatives < 60) {

    delay(500);

    Serial.print(".");

    tentatives++;
  }

  Serial.println();
  Serial.print("Statut WiFi : ");
  Serial.println(WiFi.status());

  if (WiFi.status() == WL_CONNECTED) {

    Serial.println("WiFi connecte !");
    Serial.print("Adresse IP : ");
    Serial.println(WiFi.localIP());

    return true;
  }

  Serial.println("Echec connexion WiFi !");

  return false;
}


// ================================
// Reconnexion WiFi
// ================================

void verifierWiFi() {

  if (WiFi.status() != WL_CONNECTED) {

    Serial.println("WiFi deconnecte !");

    mqtt.disconnect();

    connecterWiFi();
  }
}


// ================================
// Connexion MQTT
// ================================

void connecterMQTT() {

  if (WiFi.status() != WL_CONNECTED) {
    return;
  }

  Serial.print("Connexion MQTT...");

  if (mqtt.connect(
        "SmartParking_ESP32_Chaima",
        MQTT_USERNAME,
        MQTT_PASSWORD
      )) {

    Serial.println("Connecte avec TLS et authentification !");

  }
  else {

    Serial.print("Echec MQTT, code : ");
    Serial.println(mqtt.state());

    delay(2000);
  }
}

// ================================
// Envoi des données MQTT
// ================================

void envoyerDonnee(int numero, float distance) {

  String topic =
    "parking/space" + String(numero) + "/telemetry";

  String etat;

  if (distance < 0) {
    etat = "UNKNOWN";
  }
  else if (distance < SEUIL) {
    etat = "OCCUPEE";
  }
  else {
    etat = "LIBRE";
  }

  // Mise à jour des LEDs
  mettreAJourLED(numero, distance);

  // Construction du JSON
  String json = "{";

  json += "\"device_id\":\"ESP32_PARKING_01\",";
  json += "\"space_id\":" + String(numero) + ",";
  json += "\"state\":\"" + etat + "\",";
  json += "\"distance_cm\":";

  if (distance < 0) {
    json += "null";
  }
  else {
    json += String(distance, 2);
  }

  json += ",\"sensor_ok\":";
  json += (distance >= 0 ? "true" : "false");

  json += ",\"source\":\"";
  json += (MODE_SIMULATION ? "simulation" : "sensor");
  json += "\",";

  json += "\"ts\":" + String(millis()) + ",";
  json += "\"seq\":" + String(sequenceNumber);

  json += "}";

  if (publierMessageChiffre(topic.c_str(), json)) {

    Serial.println("MQTT chiffre envoye : " + topic);
  }
  else {

    Serial.println("Erreur publication MQTT chiffre !");
  }
}



// ================================
// Initialisation
// ================================

void setup() {

  Serial.begin(115200);

  if (!initialiserCleAES()) {
    while (true) {
      delay(1000);
    }
  }
  

  // Capteurs
  pinMode(TRIG1, OUTPUT);
  pinMode(ECHO1, INPUT);

  pinMode(TRIG2, OUTPUT);
  pinMode(ECHO2, INPUT);

  pinMode(TRIG3, OUTPUT);
  pinMode(ECHO3, INPUT);

  // LEDs
  pinMode(LED_GREEN1, OUTPUT);
  pinMode(LED_RED1, OUTPUT);

  pinMode(LED_GREEN2, OUTPUT);
  pinMode(LED_RED2, OUTPUT);

  pinMode(LED_GREEN3, OUTPUT);
  pinMode(LED_RED3, OUTPUT);

  // Extinction initiale des LEDs
  digitalWrite(LED_GREEN1, LOW);
  digitalWrite(LED_RED1, LOW);

  digitalWrite(LED_GREEN2, LOW);
  digitalWrite(LED_RED2, LOW);

  digitalWrite(LED_GREEN3, LOW);
  digitalWrite(LED_RED3, LOW);

  Serial.println("SMART PARKING SYSTEM");

  randomSeed(micros());

  if (MODE_SIMULATION) {
    initialiserSimulation();
    Serial.println("Mode simulation intelligente active");
  }
  else {
    Serial.println("Mode capteurs reels active");
  }

  // Connexion WiFi
  bool wifiConnecte = connecterWiFi();

  // Configuration MQTT
  mqtt.setServer(MQTT_BROKER, MQTT_PORT);
  mqtt.setBufferSize(512);

  // Activation TLS
  espClient.setCACert(root_ca);

  if (!wifiConnecte) {
    Serial.println("Verifier la connexion WiFi !");
  }

} // Fermeture de setup()


// ================================
// Boucle principale
// ================================

void loop() {

  verifierWiFi();

  if (WiFi.status() == WL_CONNECTED) {

    if (!mqtt.connected()) {
      connecterMQTT();
    }

    mqtt.loop();

    if (mqtt.connected()) {

      float d1 = lireDistance(1, TRIG1, ECHO1);
      delay(50);

      float d2 = lireDistance(2, TRIG2, ECHO2);
      delay(50);

      float d3 = lireDistance(3, TRIG3, ECHO3);

      Serial.println("\n--- SMART PARKING ---");

      Serial.println("Place 1 : " + String(d1, 1) + " cm");
      Serial.println("Place 2 : " + String(d2, 1) + " cm");
      Serial.println("Place 3 : " + String(d3, 1) + " cm");

      envoyerDonnee(1, d1);
      envoyerDonnee(2, d2);
      envoyerDonnee(3, d3);

      sequenceNumber++;
    }
  }

  delay(5000);
}
