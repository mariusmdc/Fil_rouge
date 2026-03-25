# Choix techniques — Les trois piliers de notre sécurisation

---

## 1. Python Flask — le cœur de l'API

Nous avons choisi **Flask** comme framework pour construire notre API car il est léger, rapide à mettre en place et parfaitement adapté à un projet de cette échelle.

Flask joue le rôle de **chef d'orchestre** de toute l'infrastructure : c'est lui qui reçoit les requêtes du client, vérifie le statut de sa licence dans le fichier `licenses.json`, décide d'autoriser ou de refuser l'accès, puis renvoie la réponse appropriée.

Chaque endpoint de l'API correspond à une action précise :

| Endpoint | Méthode | Rôle |
|---|---|---|
| `/health` | `GET` | Vérifier que le serveur est disponible |
| `/run_encrypted_code` | `POST` | Exécuter le programme protégé si la licence est active |
| `/update_license` | `POST` | Permettre à l'admin de gérer les accès à distance |

L'avantage majeur de cette approche est que **le client ne voit jamais le code métier** : il interagit uniquement avec l'API, qui garde toute la logique sensible enfermée sur le serveur.

![serveur_working](image-5.png)
---

## 2. OpenSSL AES-256-CBC — le chiffrement du code protégé

Pour garantir que le code source du programme ne puisse jamais être lu même en cas d'accès physique au serveur, nous avons chiffré le fichier `code.txt` avec **OpenSSL en utilisant l'algorithme AES-256-CBC**.

AES-256 est aujourd'hui considéré comme l'un des standards de chiffrement les plus robustes au monde — il est utilisé par les gouvernements et les institutions financières pour protéger leurs données les plus sensibles.

Nous avons renforcé ce chiffrement avec trois mécanismes supplémentaires :

- **Un sel aléatoire** — empêche deux chiffrements identiques d'un même fichier de produire le même résultat, ce qui bloque les attaques par comparaison.
- **PBKDF2** — une fonction de dérivation de clé qui rend les attaques par dictionnaire extrêmement coûteuses en temps de calcul.
- **Une passphrase isolée** — stockée uniquement sur le serveur, dans un fichier protégé, elle ne quitte jamais la machine.

La commande utilisée pour chiffrer le code source :

```bash
openssl enc -aes-256-cbc -salt \
    -in code.txt \
    -out code.enc \
    -pass file:config/passphrase.txt \
    -pbkdf2
```

> **Concrètement** : même si quelqu'un récupérait le fichier `code.enc` depuis le serveur, il se retrouverait face à un fichier totalement illisible sans la passphrase — ce qui protège intégralement la propriété intellectuelle du logiciel.

**Code crypté:**

![code_crypté](image-7.png)

**Code décrypté:**

![code_décrypté](image-6.png)

---

## 3. UFW — le pare-feu qui contrôle les accès réseau

**UFW (Uncomplicated Firewall)** est l'outil que nous avons utilisé pour sécuriser chaque VM au niveau réseau. Son rôle est simple mais fondamental : il définit quelles connexions sont autorisées à entrer ou sortir de chaque machine.

### Configuration appliquée par VM

| VM | Ports ouverts | Ports bloqués |
|---|---|---|
| VM Serveur | 22 (SSH), 8080 (API Flask) | Tout le reste |
| VM Admin | 22 (SSH) | Tout le reste |
| VM Client | 22 (SSH) | Tout le reste |

### Commandes utilisées

```bash
# Vérifier le statut du pare-feu
sudo ufw status

# Autoriser le port SSH
sudo ufw allow 22

# Autoriser le port de l'API Flask
sudo ufw allow 8080

# Activer UFW
sudo ufw enable
```

Cette configuration suit le principe du **moindre privilège** : une machine n'expose que ce dont elle a strictement besoin, ce qui réduit considérablement la surface d'attaque.

![firewall_status](image-8.png)

En pratique, si un acteur malveillant tentait de se connecter sur un port non autorisé, UFW bloquerait silencieusement la tentative et la consignerait dans les logs — renforçant ainsi la **traçabilité** de toute activité suspecte sur l'infrastructure.

---

## Synthèse

Ces trois technologies forment une chaîne de sécurité cohérente et complémentaire :

```
UFW          →   contrôle qui peut joindre le serveur au niveau réseau
Flask API    →   contrôle qui a le droit d'exécuter le code au niveau applicatif
OpenSSL      →   protège le code même en cas d'accès direct au serveur
```

Ensemble, elles garantissent qu'un utilisateur non autorisé ne peut ni atteindre le serveur, ni exécuter le programme, ni lire le code source — même s'il contournait l'une des couches.

---

## Mise en œuvre complète — Code par machine

### VM Serveur

#### 1. Installer les dépendances

```bash
sudo apt update
sudo apt install python3-flask python3-cryptography openssl -y
```

#### 2. Créer la structure de dossiers

```bash
mkdir -p ~/api_securisee/config ~/api_securisee/logs
cd ~/api_securisee
```

#### 3. Créer le code métier à protéger (`code.txt`)

```bash
nano code.txt
```

Contenu du fichier :

```
Données confidentielles entreprise :
- Chiffre d'affaires 2024 : 1 250 000 €
- Marge nette : 34 %
- Score de performance : 98/100
```

#### 4. Générer la passphrase de chiffrement

```bash
openssl rand -base64 32 > config/passphrase.txt
```

#### 5. Chiffrer le code source avec AES-256-CBC

```bash
openssl enc -aes-256-cbc -salt \
    -in code.txt \
    -out code.enc \
    -pass file:config/passphrase.txt \
    -pbkdf2
```

#### 6. Vérifier que le chiffrement fonctionne

```bash
openssl enc -aes-256-cbc -d \
    -in code.enc \
    -pass file:config/passphrase.txt \
    -pbkdf2
```

Vous devez voir le contenu de `code.txt` s'afficher — si oui, le chiffrement est validé.

#### 7. Créer le fichier de licences (`licenses.json`)

```bash
nano licenses.json
```

```json
{
  "CLIENT001": "ACTIVE",
  "CLIENT002": "REVOKED"
}
```

#### 8. Créer l'API Flask (`app.py`)

```bash
nano app.py
```

```python
from flask import Flask, request, jsonify
import subprocess, json, os, logging

app = Flask(__name__)

logging.basicConfig(
    filename='logs/server.log',
    level=logging.INFO,
    format='%(asctime)s %(message)s'
)

ADMIN_TOKEN = "token-secret-admin"
LICENSES_FILE = "licenses.json"
CODE_ENC = "code.enc"
PASSPHRASE_FILE = "config/passphrase.txt"

def charger_licences():
    with open(LICENSES_FILE, 'r') as f:
        return json.load(f)

def sauvegarder_licences(licences):
    with open(LICENSES_FILE, 'w') as f:
        json.dump(licences, f, indent=2)

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok"})

@app.route('/run_encrypted_code', methods=['POST'])
def run_encrypted_code():
    data = request.json
    client_id = data.get('client_id')
    licences = charger_licences()

    logging.info(f"Tentative : {client_id} depuis {request.remote_addr}")

    if not client_id or client_id not in licences:
        logging.warning(f"Client inconnu : {client_id}")
        return jsonify({"status": "error", "message": "Unknown client"}), 403

    if licences[client_id] != "ACTIVE":
        logging.warning(f"Licence révoquée : {client_id}")
        return jsonify({"status": "error", "message": "Access denied"}), 403

    resultat = subprocess.check_output([
        "openssl", "enc", "-aes-256-cbc", "-d",
        "-in", CODE_ENC,
        "-pass", f"file:{PASSPHRASE_FILE}",
        "-pbkdf2"
    ]).decode()

    logging.info(f"Accès autorisé : {client_id}")
    return jsonify({"status": "success", "result": resultat})

@app.route('/update_license', methods=['POST'])
def update_license():
    data = request.json

    if data.get('admin_token') != ADMIN_TOKEN:
        return jsonify({"message": "Token invalide"}), 403

    client_id = data.get('client_id')
    statut = data.get('status')

    if statut not in ['ACTIVE', 'REVOKED']:
        return jsonify({"message": "Statut invalide"}), 400

    licences = charger_licences()
    licences[client_id] = statut
    sauvegarder_licences(licences)

    logging.info(f"Licence {client_id} -> {statut}")
    return jsonify({"message": f"Licence {client_id} mise à jour : {statut}"})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)
```

#### 9. Configurer UFW sur le serveur

```bash
sudo ufw allow 22
sudo ufw allow 8080
sudo ufw enable
sudo ufw status
```

#### 10. Lancer l'API

```bash
cd ~/api_securisee
python3 app.py
```

Ou en arrière-plan pour ne pas bloquer le terminal :

```bash
nohup python3 app.py > logs/server.log 2>&1 &
```

---

### VM Client

#### 1. Installer les dépendances

```bash
sudo apt update
sudo apt install curl jq -y
```

#### 2. Créer le dossier et la configuration

```bash
mkdir -p ~/client-software/logs
nano ~/client-software/config.sh
```

```bash
SERVER_IP="192.168.100.10"
SERVER_PORT="8080"
CLIENT_ID="CLIENT001"
API_BASE_URL="http://${SERVER_IP}:${SERVER_PORT}"
LOG_FILE=~/client-software/logs/client.log
```

#### 3. Créer le script client (`run_software.sh`)

```bash
nano ~/client-software/run_software.sh
```

```bash
#!/bin/bash
source ~/client-software/config.sh

echo "Connexion au serveur $SERVER_IP..."

# Vérification que le serveur est disponible
HEALTH=$(curl -s "$API_BASE_URL/health")
if [ "$HEALTH" != '{"status":"ok"}' ]; then
    echo "Serveur inaccessible."
    exit 1
fi

# Envoi de la requête avec l'identifiant client
REPONSE=$(curl -s -X POST "$API_BASE_URL/run_encrypted_code" \
    -H "Content-Type: application/json" \
    -d "{\"client_id\": \"$CLIENT_ID\"}")

STATUT=$(echo "$REPONSE" | jq -r '.status')

if [ "$STATUT" = "success" ]; then
    echo "Accès autorisé. Résultat :"
    echo "$REPONSE" | jq -r '.result'
else
    echo "Accès refusé : $(echo $REPONSE | jq -r '.message')"
fi

echo "$(date) - $STATUT" >> "$LOG_FILE"
```

#### 4. Rendre le script exécutable et le lancer

```bash
chmod +x ~/client-software/run_software.sh
./client-software/run_software.sh
```

**Résultat attendu si la licence est ACTIVE :**

```
Connexion au serveur 192.168.100.10...
Accès autorisé. Résultat :
Données confidentielles entreprise :
- Chiffre d'affaires 2024 : 1 250 000 €
- Marge nette : 34 %
- Score de performance : 98/100
```
![accès_réussi](image-3.png)

**Résultat attendu si la licence est REVOKED :**

```
Connexion au serveur 192.168.100.10...
Accès refusé : Access denied
```
![accès_refusé](image-4.png)
---

### VM Admin

#### 1. Installer les dépendances

```bash
sudo apt update
sudo apt install curl jq -y
```

#### 2. Créer le dossier et la configuration

```bash
mkdir -p ~/admin-tools/logs
nano ~/admin-tools/config.sh
```

```bash
SERVER_IP="192.168.100.10"
SERVER_PORT="8080"
ADMIN_TOKEN="token-secret-admin"
API_BASE_URL="http://${SERVER_IP}:${SERVER_PORT}"
LOG_FILE=~/admin-tools/logs/admin.log
```

#### 3. Créer le script admin (`manage_license.sh`)

```bash
nano ~/admin-tools/manage_license.sh
```

```bash
#!/bin/bash
source ~/admin-tools/config.sh

CLIENT_ID=$1
STATUT=$2

if [ -z "$CLIENT_ID" ] || [ -z "$STATUT" ]; then
    echo "Usage : ./manage_license.sh <CLIENT_ID> <ACTIVE|REVOKED>"
    exit 1
fi

REPONSE=$(curl -s -X POST "$API_BASE_URL/update_license" \
    -H "Content-Type: application/json" \
    -d "{\"admin_token\": \"$ADMIN_TOKEN\", \"client_id\": \"$CLIENT_ID\", \"status\": \"$STATUT\"}")

echo "Réponse serveur : $(echo $REPONSE | jq -r '.message')"
echo "$(date) - $CLIENT_ID -> $STATUT" >> "$LOG_FILE"
```

#### 4. Rendre le script exécutable

```bash
chmod +x ~/admin-tools/manage_license.sh
```

#### 5. Activer ou révoquer une licence

```bash
# Activer CLIENT001
./admin-tools/manage_license.sh CLIENT001 ACTIVE

# Révoquer CLIENT001
./admin-tools/manage_license.sh CLIENT001 REVOKED
```

**Résultat attendu :**

```
Réponse serveur : Licence CLIENT001 mise à jour : REVOKED
```

---

## Flux de démonstration complet

Voici l'enchaînement exact à réaliser lors de l'oral pour démontrer le projet :

```
1. VM Serveur  →  python3 app.py
2. VM Client   →  ./run_software.sh        (licence ACTIVE  → succès)
3. VM Admin    →  ./manage_license.sh CLIENT001 REVOKED
4. VM Client   →  ./run_software.sh        (licence REVOKED → refus)
```

Ce flux démontre le **contrôle d'accès dynamique en temps réel** : aucune modification n'est faite sur la VM Client, pourtant son accès est immédiatement coupé dès que l'admin révoque sa licence.