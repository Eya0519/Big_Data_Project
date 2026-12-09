# Plateforme de monitoring de sécurité et d'authentification (Stack ELK)

[![CI](https://github.com/Eya0519/Big_Data_Project/actions/workflows/ci.yml/badge.svg)](https://github.com/Eya0519/Big_Data_Project/actions/workflows/ci.yml)
![Couverture](https://img.shields.io/badge/couverture-88%25-brightgreen)
![Tests](https://img.shields.io/badge/tests-354-brightgreen)
![Python](https://img.shields.io/badge/python-3.11-blue)

Mini-projet Big Data, **Scénario C : Sécurité et Authentification**.

Application de centralisation et d'analyse de logs de sécurité : les fichiers CSV et JSON sont validés par une API Flask, ingérés par Logstash, indexés dans Elasticsearch et explorés avec Kibana. MongoDB conserve les métadonnées des imports et l'historique des recherches, Redis met en cache les recherches et les statistiques.

> **État d'avancement (semaine 5 terminée) :** infrastructure Docker, ingestion, API REST, authentification avec deux rôles, interface web (connexion, tableau de bord, import, recherche et export CSV, alertes, règles), dashboard Kibana intégré et moteur d'alertes sont en place. Les modules avancés livrés sont l'alerting (G), le temps réel avec Kafka (H) et le CI/CD (K). Les exigences non fonctionnelles sont justifiées dans [`docs/EXIGENCES_NON_FONCTIONNELLES.md`](docs/EXIGENCES_NON_FONCTIONNELLES.md).

## Architecture

| Service | Version | Rôle | Port |
|---|---|---|---|
| Elasticsearch | 8.19.23 | Stockage et recherche des événements | 9200 |
| Logstash | 8.19.23 | Lecture, transformation et enrichissement des logs | 9600 (interne) |
| Kibana | 8.19.23 | Exploration et visualisation | 5601 |
| MongoDB | 7 | Métadonnées des imports, historique des recherches | 27017 |
| Redis | 7.2 | Cache des recherches et des statistiques | 6379 |
| Application Flask | Python 3.11 | Interface web, API REST, moteur d'alertes, cloche de notifications | 8000 |
| Worker d'alertes | Python 3.11 | Analyse périodique des règles et notifications Discord (même image que l'application) | – |

Elasticsearch, Kibana, MongoDB et Redis ne sont accessibles que depuis la machine locale (`127.0.0.1`). Seule l'application Flask, protégée par authentification, est exposée.

Flux de données :

```
Navigateur ──► Flask (connexion, rôles) ──┐
POST /upload ──► validation ──► data/csv ou data/json ──► Logstash ──► Elasticsearch ──► Kibana
                     │                                                       ▲
                     └──► MongoDB (métadonnées, statut)                      │
GET /search, /api/v1/logs, /api/v1/stats ──► Redis (cache) ──────────────────┘
```

## Prérequis

- Docker 24 ou supérieur avec Docker Compose 2 (`docker compose version`)
- Python 3 avec le module `venv` (génération des données de test et tests)
- Environ 4 Go de RAM disponibles et 5 Go d'espace disque
- **Windows / macOS :** Docker Desktop (sous Windows, avec le backend WSL 2). Le fichier `vm.max_map_count` ci-dessous ne concerne que Linux. Sous Windows, utiliser Git Bash ou WSL pour lancer les scripts `.sh`.
- **Linux :** Elasticsearch exige une limite de mappages mémoire plus élevée :

```bash
sudo sysctl -w vm.max_map_count=262144
# pour la rendre permanente :
echo "vm.max_map_count=262144" | sudo tee -a /etc/sysctl.conf
```

## Installation et démarrage

**1. Cloner le dépôt et créer le fichier d'environnement**

```bash
git clone https://github.com/Eya0519/Big_Data_Project.git
cd Big_Data_Project
cp .env.example .env
```

Éditer `.env` : remplacer chaque `change_me` par un vrai mot de passe (lettres et chiffres uniquement, sans espaces ni guillemets), générer la clé de session et choisir les mots de passe des deux comptes de l'application (8 caractères minimum) :

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"   # à coller dans SECRET_KEY
```

**2. Générer les données de test avec Faker**

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r scripts/requirements.txt
python scripts/gen_logs.py --format csv  --count 1000 --output data/csv/security_logs.csv
python scripts/gen_logs.py --format json --count 500  --output data/json/security_logs.json
```

Les événements couvrent les cinq catégories du scénario (authentification, intrusion, accès sensibles, pare-feu, audit) et incluent deux scénarios de force brute. L'option `--seed` rend un fichier reproductible et `--help` liste toutes les options.

**3. Démarrer l'infrastructure**

```bash
docker compose up -d elasticsearch kibana mongo redis
docker compose ps
```

Attendre que les quatre services soient `healthy` (1 à 2 minutes).

**4. Charger le template d'index Elasticsearch** (avant l'ingestion)

```bash
curl -X PUT localhost:9200/_index_template/security_logs \
  -H 'Content-Type: application/json' \
  -d @elasticsearch/security_logs_template.json
```

La réponse attendue est `{"acknowledged":true}`.

**5. Démarrer Logstash et l'application web**

```bash
docker compose up -d --build
```

**6. Importer le dashboard Kibana** (une seule fois, une fois Kibana prêt)

```bash
./scripts/kibana_import.sh
```

Le script crée la data view `security_logs*` et les quatre visualisations du dashboard « SecureLog – Vue d'ensemble », qui s'affiche ensuite dans l'application (menu *Analyses*). Il remplace la création manuelle de la data view décrite plus bas.

**Temps de démarrage estimé :** environ 3 à 5 minutes une fois les images téléchargées. Le premier lancement est plus long (environ 3 Go d'images).

> Démarrer le projet avec `docker compose up -d` sans nom de service : sinon Logstash ou Kibana peuvent rester arrêtés et les fichiers importés ne seront pas indexés.

## Vérification du fonctionnement

```bash
docker compose ps
curl localhost:8000/health
curl 'localhost:9200/security_logs*/_count?pretty'
curl 'localhost:9200/logs_parse_errors/_count?pretty'    # index absent ou vide = aucune erreur d'analyse
```

`/health` doit renvoyer `"status":"healthy"` avec Elasticsearch, MongoDB et Redis à `"up"`.

**Kibana :** après `./scripts/kibana_import.sh`, la data view et le dashboard existent déjà. Pour les recréer à la main : *Stack Management → Data Views → Create data view* avec le motif `security_logs*` et le champ de temps `@timestamp`.

**Dashboard Kibana :** pour sauvegarder des modifications faites dans Kibana, lancer `./scripts/kibana_export.sh` puis commiter `kibana/securelog-dashboard.ndjson`.

## Accès

| Interface | URL |
|---|---|
| Documentation interactive de l'API (Swagger) | http://localhost:8000/apidocs |
| Spécification OpenAPI | http://localhost:8000/openapi.yaml |
| Application web (page de connexion) | http://localhost:8000 |
| Kibana | http://localhost:5601 |
| Elasticsearch | http://localhost:9200 |

## Comptes et rôles

L'application exige une connexion. Deux comptes sont créés au démarrage à partir de `.env` (`ADMIN_EMAIL`, `ADMIN_PASSWORD`, `ANALYST_EMAIL`, `ANALYST_PASSWORD`) :

| Rôle | Droits |
|---|---|
| Administrateur | Tout : import, recherche, export, alertes, modification des règles de détection, création d'utilisateurs |
| Analyste | Consultation, recherche, export, import, traitement des alertes (changement de statut). Les règles sont en lecture seule |

Sécurité de l'authentification : mots de passe hachés (scrypt), changement de mot de passe avec saisie de l'actuel (mêmes limites d'essais que la connexion), cookie de session `HttpOnly` et `SameSite=Lax` valable 8 heures, verrouillage après 5 échecs en 15 minutes, journal d'audit des connexions, déconnexions, exports CSV, analyses, changements de statut d'alerte, modifications de règles, créations d'utilisateurs et changements de mot de passe (collection MongoDB `audit_events`). Les imports sont tracés dans l'historique des fichiers (`/api/v1/files`).

## Pages de l'application

| Page | Rôle |
|---|---|
| `/login` | Connexion |
| `/dashboard` | Indicateurs (événements, échecs et taux de réussite des connexions, alertes ouvertes), courbe Chart.js des événements par jour, alertes récentes et derniers événements |
| `/analyses` | Dashboard Kibana intégré (par jour, par pays, top IP, gravité) |
| `/import` | Import CSV / JSON avec validation et suivi du statut ; historique des imports filtrable (statut, période), triable et paginé |
| `/recherche` | Recherche multicritères (50 résultats par page par défaut), détail d'un événement, export CSV |
| `/historique` | Historique des recherches du compte (celles de tous les comptes pour un administrateur), avec un bouton pour relancer une recherche |
| `/alertes` | Liste des alertes, filtres (gravité, statut, adresse IP), détail, changement de statut, bouton « Analyser maintenant » |
| `/regles` | Règles de détection (seuils, fenêtre, pays autorisés) modifiables par l'administrateur |
| `/audit` | Journal d'audit (administrateur) : qui a fait quoi, quand, depuis quelle IP ; filtres (événement, compte, IP, période), pagination et export CSV |
| `/rapports` | Rapport mensuel de conformité (administrateur) : connexions, alertes, imports, activité tracée, points de contrôle ; impression en PDF et CSV |
| `/utilisateurs` | Liste et création des comptes (administrateur uniquement ; un analyste reçoit une page « Accès refusé ») |
| `/profil` | Informations du compte, droits du rôle, changement de mot de passe, activité récente (connexions réussies et échouées, exports, etc.) |

## Audit et conformité

**Journal d'audit** (`/audit`, administrateur). Chaque action sensible est inscrite dans MongoDB (`audit_events`) avec la date, le compte, l'adresse IP et des détails : connexions réussies, échouées ou verrouillées, déconnexions, changements de mot de passe, créations de comptes, **imports de fichiers**, exports CSV, analyses, changements de statut d'alerte, modifications, essais et sourdines de règles, tests de notifications, rapports générés, exports du journal. Les mots de passe n'y figurent jamais. L'application ne permet ni de modifier ni de supprimer une entrée. Le journal se filtre (événement, compte, IP, période) et s'exporte en CSV.

**Rapport mensuel de conformité** (`/rapports`, administrateur, exigence RM-05). Pour un mois civil (UTC) : nombre d'événements, authentifications (réussies, échouées, taux de réussite, connexions depuis un pays non autorisé), adresses IP et pays à l'origine des échecs, alertes (créées, résolues, par gravité, délai moyen de résolution, critiques encore ouvertes), imports, activité tracée dans le journal et cinq points de contrôle (« conforme » ou « à examiner » avec la valeur constatée). Il se consulte à l'écran, s'imprime en PDF depuis le navigateur (bouton « Imprimer / PDF ») et se télécharge en CSV. Les chiffres d'événements viennent d'Elasticsearch, le reste de MongoDB.

## Alertes

Le moteur analyse les événements indexés et crée des alertes dans MongoDB. Il s'exécute automatiquement après chaque import, **toutes les minutes grâce au service `alert-worker`** (réglable avec `ALERT_INTERVAL_SECONDS`), et à la demande (bouton « Analyser maintenant » ou `POST /api/v1/alerts/analyze`). Un verrou Redis empêche deux analyses simultanées. La page Alertes indique le dernier passage du worker.

| Règle | Condition | Gravité |
|---|---|---|
| Connexions échouées répétées | 5 échecs ou plus en 5 minutes depuis la même IP (seuil et fenêtre modifiables) | Élevée, critique à partir de 2 fois le seuil |
| Connexion depuis un pays non autorisé | Pays absent de la liste autorisée (Tunisie, France par défaut) | Élevée si au moins une connexion réussie, sinon moyenne |
| Tentative d'intrusion | Événements d'intrusion d'une même IP | Élevée, critique à partir de 3 événements |

Une alerte a un statut (`nouvelle`, `en_cours`, `resolue`). Relancer l'analyse ne recrée pas les alertes existantes et ne réinitialise jamais leur statut (empreinte unique par alerte). La page Alertes affiche le délai moyen de résolution (de la création de l'alerte à sa résolution).

### Blocage automatique d'IP

Cas d'usage du scénario C : « bloquer automatiquement une IP après 5 tentatives échouées ». Une adresse est **refusée (403) par l'application** dans trois cas : 5 échecs de connexion depuis la même IP (comptes quelconques, 15 minutes), une alerte « tentatives de connexion répétées » créée par le moteur à partir des logs (option « Bloquer automatiquement » de la règle), ou un blocage manuel de l'administrateur. Le blocage expire seul (`BLOCK_MINUTES`) et se lève depuis la page **IP bloquées** (`/ip-bloquees`) ou `DELETE /api/v1/blocklist/{ip}`. Chaque blocage est tracé dans le journal d'audit et notifié sur Discord et le webhook. Les adresses locales, de confiance (`TRUSTED_IPS`) et privées ne sont jamais bloquées automatiquement, pour ne pas vous enfermer dehors.

Pour une démonstration depuis votre poste (adresse privée Docker), mettez `BLOCK_PRIVATE_IPS=true` dans `.env`, relancez `docker compose up -d webapp alert-worker`, puis saisissez 5 mauvais mots de passe. En cas d'enfermement : `docker compose exec mongo mongosh -u <MONGO_USER> -p <MONGO_PASSWORD> --authenticationDatabase admin security_monitor --eval 'db.blocked_ips.updateMany({}, {$set:{active:false}})'`, puis `docker compose exec redis redis-cli -a <REDIS_PASSWORD> flushdb` ou attendez 15 secondes.

## Notifications

Chaque alerte est notifiée par trois canaux indépendants :

| Canal | Où | Activation |
|---|---|---|
| **Application** | Cloche dans l'en-tête de toutes les pages (nombre de non lues, liste, « Tout marquer comme lu ») et API `/api/v1/notifications` | Toujours active |
| **Discord** | Message coloré selon la gravité dans un salon | `DISCORD_WEBHOOK_URL` dans `.env` |
| **Webhook générique** | JSON envoyé en POST à l'adresse de votre choix (outil de ticketing, SIEM, Slack via passerelle…) | `ALERT_WEBHOOK_URL` dans `.env`, et `ALERT_WEBHOOK_SECRET` pour le signer |

**Application.** Les notifications sont partagées, mais chaque compte garde son propre état « lu ». La cloche se met à jour toutes les 30 secondes ; un clic sur une notification ouvre la page Alertes. Elles sont supprimées au bout de 30 jours.

**Discord.** Dans Discord : Paramètres du salon, Intégrations, Webhooks, Nouveau webhook, Copier l'URL. La coller dans `.env` (`DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...`, secret, jamais versionné), puis `docker compose up -d webapp alert-worker`.

**Webhook générique.** Chaque alerte est envoyée en `POST` avec un corps JSON stable :

```json
{"event": "alert.created", "rule": "failed_logins", "rule_label": "Tentatives de connexion répétées",
 "severity": "elevee", "ip": "41.226.10.4", "country": null, "count": 7, "users": ["alice"],
 "description": "7 échecs de connexion depuis 41.226.10.4 ...", "first_seen": "2026-12-09T14:20:38Z", "last_seen": "2026-12-09T14:22:10Z"}
```

`event` vaut `alert.created`, `alert.reminder` ou `test`. Avec `ALERT_WEBHOOK_SECRET`, l'en-tête `X-SecureLog-Signature: sha256=<hmac>` permet au récepteur de vérifier l'origine : c'est le HMAC-SHA256 du corps exact reçu, en hexadécimal. Pour essayer sans rien installer, un récepteur de test public comme webhook.site donne une adresse à coller dans `ALERT_WEBHOOK_URL`.

Les canaux externes se testent avec le bouton « Tester les canaux externes » de la page « Règles de sécurité » (administrateur). Sans adresse, un canal est simplement désactivé. Règles communes aux trois canaux :

- une alerte est notifiée une fois, à sa création ; une alerte résolue n'est jamais notifiée ;
- **délai de rappel** (`cooldown_minutes`, 60 par défaut, par règle) : une alerte déjà notifiée n'est renotifiée (« Rappel ») que si elle a grossi et que ce délai est écoulé ;
- **sourdine** (administrateur, 1 heure à 7 jours, par règle) : la règle continue de créer des alertes sans notification ; celles créées pendant la sourdine sont notifiées à sa fin ;
- **pas d'inondation** : quand un canal est activé pour la première fois, les alertes déjà existantes ne sont pas renvoyées, seules les nouvelles le sont ; au plus 10 messages par analyse et par canal externe ;
- si un canal externe est en panne, l'envoi est retenté à l'analyse suivante sans doubler les autres canaux ;
- les adresses et le secret ne sont jamais renvoyés par l'API ni écrits dans les journaux ; les messages Discord ne peuvent mentionner personne (`@everyone`).

### Tester une règle avant de l'activer

Sur la page « Règles de sécurité », « Tester la règle » (ou `POST /api/v1/rules/{key}/test`) simule la règle avec les valeurs saisies dans le formulaire, sans les enregistrer : nombre d'alertes détectées, nouvelles ou déjà connues, et les plus graves. Rien n'est créé et aucune notification n'est envoyée.

## Streaming (Kafka) et logs en direct

Les fichiers importés suivent les pipelines CSV et JSON. Un **flux continu** passe en plus par Kafka, **avant Logstash** :

```
POST /api/v1/ingest ─┐
générateur de démo ──┴─► Kafka (topic securelog.events) ─► Logstash (pipeline kafka) ─► Elasticsearch ─► application et Kibana
                              └─► WebSocket /ws/live ─► page « Logs en direct »
```

- **Kafka** : un seul broker en mode KRaft (sans Zookeeper), le topic est créé par le service `kafka-init`. Il ajoute environ 0,5 à 1 Go de mémoire.
- **Logstash** : le pipeline `logstash/pipeline/kafka.conf` lit le topic, applique les mêmes filtres que le pipeline JSON (date, géolocalisation, tag `kafka_stream`) et écrit dans l'index mensuel. Les messages illisibles vont dans `logs_parse_errors`.
- **Ingestion** : `POST /api/v1/ingest` valide un événement ou un lot (500 au plus) puis le publie. Limité à `INGEST_PER_MINUTE` par compte (compteur Redis).
- **Page « Logs en direct »** (`/logs-direct`) : un WebSocket reçoit les nouveaux événements directement depuis Kafka, sans interroger Elasticsearch. Indicateur de connexion avec reconnexion automatique, compteurs (logs par seconde, erreurs par minute, utilisateurs connectés, requêtes actives), graphique du débit, filtres en direct (niveau, service, texte), pause et reprise, tampon de 200 lignes, couleurs par niveau, et alertes visuelles (notification du bureau, pastille dans le titre de l'onglet, son facultatif, clignotement de la page).

Démonstration :

```bash
docker compose up -d                                   # démarre aussi Kafka et le topic
docker compose --profile demo up -d log-generator      # flux de démonstration : 2 événements/s et une attaque toutes les 90 s
docker compose logs -f log-generator                   # voir les attaques simulées
docker compose --profile demo stop log-generator       # arrêter le flux
```

Ouvrez ensuite **Logs en direct** : les événements arrivent seuls. Chaque attaque simulée déclenche la règle des tentatives répétées, le blocage automatique de l'IP et les notifications.

Envoi à la main :

```bash
curl -s -c cj -X POST localhost:8000/login -H 'Content-Type: application/json' -d '{"email":"VOTRE_EMAIL","password":"VOTRE_MOT_DE_PASSE"}' >/dev/null
curl -s -b cj -X POST localhost:8000/api/v1/ingest -H 'Content-Type: application/json' \
  -d '{"ip_source":"93.184.216.34","type_evenement":"authentication","resultat":"echec","niveau":"eleve","service":"auth-service","description":"Echec de test"}'
```

## API REST

La documentation complète, avec un bouton « Try it out » pour chaque route, est disponible sur `/apidocs`. La spécification `openapi.yaml` peut aussi être importée dans Postman.

| Méthode | Route | Description |
|---|---|---|
| POST | `/login`, `/logout` | Ouvrir et fermer une session |
| GET | `/api/v1/me` | Utilisateur connecté et son rôle |
| POST | `/api/v1/me/password` | Changer son mot de passe (mot de passe actuel exigé) |
| GET | `/api/v1/me/activity` | Dix derniers événements d'audit du compte connecté |
| GET, POST | `/api/v1/users` | Lister et créer des utilisateurs (administrateur) |
| GET | `/health` | État et latence d'Elasticsearch, MongoDB et Redis (public) |
| POST | `/upload` | Importer un fichier CSV ou JSON (champ `file`) |
| GET | `/api/v1/files` | Historique des imports et leur statut, avec filtres `status`, `from`, `to`, tri `sort`/`order` et pagination `page`/`size` |
| GET | `/api/v1/files/{id}` | Détail et statut d'un import |
| GET | `/search` | Recherche avec filtres, tri et pagination (enregistrée dans l'historique) |
| GET | `/api/v1/searches` | Dernières recherches du compte (de tous les comptes pour un administrateur), paramètre `limit` |
| GET | `/api/v1/logs` | Liste paginée des événements (mêmes filtres que `/search`) |
| GET | `/api/v1/logs/{id}` | Détail complet d'un événement |
| GET | `/api/v1/stats` | Statistiques globales pour le tableau de bord |
| GET | `/api/v1/facets` | Valeurs disponibles pour les filtres de recherche |
| GET | `/api/v1/export.csv` | Export CSV des résultats filtrés (10 000 lignes maximum) |
| GET | `/api/v1/alerts` | Alertes (filtres `severity`, `status`, `ip`, pagination) |
| GET | `/api/v1/alerts/summary` | Nombre d'alertes par gravité et par statut |
| POST | `/api/v1/alerts/analyze` | Lancer l'analyse (409 si une analyse est déjà en cours) |
| PATCH | `/api/v1/alerts/{id}` | Changer le statut d'une alerte |
| GET, PUT | `/api/v1/rules`, `/api/v1/rules/{key}` | Lire les règles ; modifier une règle (administrateur) |
| POST | `/api/v1/rules/{key}/test` | Essai à blanc d'une règle, sans rien créer (administrateur) |
| POST, DELETE | `/api/v1/rules/{key}/silence` | Mettre une règle en sourdine / réactiver ses notifications (administrateur) |
| GET | `/api/v1/notifications` | Notifications de l'application (`unread=1`, `limit`), avec l'état « lu » du compte |
| POST | `/api/v1/notifications/read-all`, `/api/v1/notifications/{id}/read` | Marquer comme lu(es) |
| GET | `/api/v1/audit`, `/api/v1/audit/export.csv` | Journal d'audit filtré et paginé ; export CSV (administrateur) |
| GET | `/api/v1/reports/monthly`, `/api/v1/reports/monthly.csv` | Rapport mensuel de conformité, `month=AAAA-MM` (administrateur) |
| POST | `/api/v1/notifications/test` | Message de test sur les canaux externes configurés (administrateur) |

Toutes les routes, sauf `/health`, `/login`, `/apidocs` et `/openapi.yaml`, exigent une session ouverte : se connecter d'abord sur `/login` dans le même navigateur, puis utiliser « Try it out ».

### Import de fichiers

```bash
curl -F "file=@mon_fichier.csv" localhost:8000/upload
```

- Formats acceptés : `.csv` (en-tête de 9 colonnes exact) et `.json` au format **NDJSON** (un objet par ligne). Taille maximale : 100 Mo.
- Le contenu est validé (colonnes, horodatages ISO 8601, adresses IP) ; les erreurs sont renvoyées avec leur numéro de ligne.
- Un fichier valide est déposé de façon atomique dans le dossier surveillé par Logstash. Son statut évolue ainsi : `pending`, `processing`, puis `indexed`, `partial` (certaines lignes en erreur d'analyse) ou `failed`. Suivre le statut avec `GET /api/v1/files/{id}`.

| Code | Signification |
|---|---|
| 201 | Fichier accepté, ingestion en cours |
| 400 | Aucun fichier reçu |
| 413 | Fichier trop volumineux |
| 415 | Extension non supportée |
| 422 | Contenu invalide (détail des erreurs par ligne) |
| 503 | Base de données indisponible |

### Recherche

Paramètres de `/search` et de `/api/v1/logs` :

| Paramètre | Description |
|---|---|
| `q` | Texte libre (description, utilisateur, ressource, service, type) |
| `ip` | Adresse IP ou plage CIDR (`41.226.10.0/24`) |
| `user`, `type`, `result`, `level`, `service` | Filtres exacts |
| `from`, `to` | Période (`2026-11-01` ou ISO 8601 ; une date seule pour `to` inclut toute la journée) |
| `page`, `size` | Pagination (50 par page par défaut, 100 au maximum) |
| `sort`, `order` | Tri : `timestamp` (défaut), `ip`, `user`, `type`, `result`, `level`, `service` ; `asc` ou `desc` |

```bash
curl 'localhost:8000/search?ip=185.220.101.5&result=echec&from=2026-11-01&size=10'
```

Les résultats sont mis en cache dans Redis pendant 60 secondes (champ `cached` dans la réponse). Seuls les 10 000 premiers résultats sont accessibles par pagination.

## Tests

Les tests utilisent `pytest`. Les tests unitaires n'ont pas besoin de Docker ; les tests d'intégration appellent l'API en cours d'exécution.

```bash
. .venv/bin/activate
pip install -r requirements-dev.txt

pytest -v -m "not integration"     # tests unitaires (sans Docker)
pytest -v -m integration           # tests d'intégration : nécessite docker compose up -d
pytest -q                          # tout lancer
```

Les tests unitaires (mongomock et fakeredis, sans Docker) couvrent la validation, la recherche, l'authentification et les rôles, le profil, les pages, l'export CSV et le moteur d'alertes ; les tests d'intégration complètent avec la pile réelle (354 tests au total).

Le test d'intégration principal importe un fichier, attend son indexation, retrouve ses événements par une recherche, lit un événement en détail, puis supprime ses événements de test.

## Tests, qualité et CI/CD

**Lancer les tests en local**

```bash
pip install -r requirements-dev.txt
pytest -m "not integration" --cov=webapp/backend --cov-report=html     # tests unitaires et rapport HTML (htmlcov/index.html)
pytest -q                                                              # tout, avec la pile Docker démarrée
flake8                                                                 # style et erreurs (configuration dans .flake8)
```

La couverture des tests unitaires est de **88 %** (seuil exigé : 70 %).

**Pipeline GitHub Actions** (`.github/workflows/ci.yml`), déclenché à chaque push et pull request sur `main` :

| Étape | Rôle |
|---|---|
| Lint | `flake8` |
| Tests unitaires | `pytest` sans Docker, échoue sous 70 % de couverture, rapport HTML en artefact |
| Tests d'intégration | démarre la pile Docker Compose complète (ELK, Kafka, MongoDB, Redis, application) et lance `pytest -m integration` |
| Image Docker | construit l'image de l'application, la publie sur `ghcr.io` (branche `main` et tags) |
| SonarCloud | analyse de qualité (bugs, vulnérabilités, duplications), active si le secret `SONAR_TOKEN` existe ; `sonar.qualitygate.wait=true` fait échouer le job si la quality gate n'est pas satisfaite |
| Staging | déploiement SSH automatique de `main` via `scripts/deploy.sh`, actif si la variable `STAGING_HOST` existe |
| Production | manuelle (« Run workflow ») ou sur un tag `vX.Y.Z`, active si la variable `PRODUCTION_HOST` existe |

Pour **bloquer le merge** si le pipeline échoue : GitHub, Settings > Branches > règle de protection de `main` > « Require status checks to pass » > cocher *Lint*, *Tests unitaires et couverture*, *Tests d'intégration* (et *SonarCloud* une fois activé).

**Environnements** : développement (local, `docker compose up -d`), staging (déployé depuis `main`) et production (tag ou déclenchement manuel). `scripts/deploy.sh <branche-ou-tag>` met à jour le serveur, attend que `/health` réponde et **revient automatiquement à la version précédente** en cas d'échec.

**Test de charge (Locust)**

```bash
pip install -r requirements-load.txt
# 100 utilisateurs concurrents pendant 2 minutes (compte analyste lu dans .env)
locust -f tests/load/locustfile.py --host http://localhost:8000 --headless -u 100 -r 10 -t 2m --csv reports/load --html reports/load.html
# test de stress : 500 utilisateurs, +25 par seconde, jusqu'à la rupture
locust -f tests/load/locustfile.py --host http://localhost:8000 --headless -u 500 -r 25 -t 5m --csv reports/stress --html reports/stress.html
```

Le scénario simule un analyste connecté : recherches, statistiques, tableau de bord, alertes, fichiers et notifications. Le rapport HTML donne, pour chaque route, le nombre de requêtes, les temps médian, 95e et 99e centile, et le taux d'erreurs ; la route la plus lente est le goulot d'étranglement à analyser.

## Configuration

Les identifiants sont lus dans le fichier `.env` (jamais versionné ; `.env.example` sert de modèle) :

| Variable | Description |
|---|---|
| `MONGO_USER`, `MONGO_PASSWORD` | Compte administrateur MongoDB |
| `REDIS_PASSWORD` | Mot de passe Redis |
| `SECRET_KEY` | Clé de signature des sessions |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | Compte administrateur de l'application |
| `ANALYST_EMAIL`, `ANALYST_PASSWORD` | Compte analyste de l'application |
| `DISCORD_WEBHOOK_URL` | Webhook Discord des notifications d'alerte (facultatif, secret) |
| `ALERT_WEBHOOK_URL`, `ALERT_WEBHOOK_SECRET` | Webhook générique (JSON) et secret de signature HMAC (facultatifs, secrets) |

Variables optionnelles de l'application (valeurs par défaut) :

| Variable | Défaut | Description |
|---|---|---|
| `MAX_UPLOAD_MB` | 100 | Taille maximale d'un import |
| `ALERT_INTERVAL_SECONDS` | 60 | Pause entre deux analyses du worker d'alertes |
| `BLOCK_THRESHOLD` | 5 | Échecs de connexion depuis une même IP avant blocage |
| `BLOCK_MINUTES` | 60 | Durée d'un blocage automatique (minutes) |
| `TRUSTED_IPS` | vide | Adresses jamais bloquées, séparées par des virgules |
| `BLOCK_PRIVATE_IPS` | false | `true` : bloque aussi les adresses privées (réseau local, Docker) |
| `KAFKA_BOOTSTRAP` / `KAFKA_TOPIC` | `kafka:9092` / `securelog.events` | Broker et topic du flux continu |
| `INGEST_PER_MINUTE` | 3000 | Événements acceptés par minute et par compte sur `POST /api/v1/ingest` |
| `GEN_RATE` / `GEN_BURST_EVERY` | 2 / 90 | Générateur de démonstration : événements par seconde, secondes entre deux attaques simulées |
| `SEARCH_CACHE_TTL` | 60 | Durée du cache de recherche (secondes) |
| `UPLOAD_DIR` | `/data` | Dossier de dépôt des fichiers importés |
| `MONGO_DB` | `security_monitor` | Nom de la base MongoDB |
| `SESSION_HOURS` | 8 | Durée de validité d'une session |
| `KIBANA_URL`, `KIBANA_PUBLIC_URL` | `http://kibana:5601`, `http://localhost:5601` | Adresse de Kibana pour l'application et pour le navigateur |

## Arrêt et réinitialisation

```bash
# Arrêter les services (les données sont conservées)
docker compose down

# Tout supprimer, y compris les données (réinitialisation complète)
docker compose down -v
```

## Structure du projet

```
.
├── docker-compose.yml
├── .env.example                      # modèle de configuration (sans secrets)
├── pytest.ini, requirements-dev.txt
├── data/
│   ├── csv/                          # fichiers CSV surveillés par Logstash
│   └── json/                         # fichiers JSON surveillés par Logstash
├── elasticsearch/
│   └── security_logs_template.json   # mapping des index security_logs*
├── logstash/
│   ├── config/pipelines.yml          # déclaration des deux pipelines
│   └── pipeline/                     # csv.conf et json.conf
├── kibana/
│   └── securelog-dashboard.ndjson    # data view, visualisations et dashboard exportés
├── docs/
│   └── EXIGENCES_NON_FONCTIONNELLES.md   # traçabilité des exigences non fonctionnelles
├── scripts/
│   ├── gen_logs.py                   # génération des données de test (Faker)
│   ├── kibana_setup.sh, kibana_import.sh, kibana_export.sh
│   └── requirements.txt
├── tests/
│   ├── test_validation.py, test_search_params.py   # tests unitaires
│   ├── test_auth.py, test_profile.py, test_pages.py, test_search_page.py, test_alerts.py
│   ├── test_alerts_advanced.py       # Discord, sourdine, rappel, essai à blanc, worker
│   ├── test_inbox.py                 # cloche de notifications, webhook générique
│   ├── test_audit_reports.py         # journal d'audit, rapport mensuel
│   ├── test_integration.py           # tests d'intégration de l'API
│   └── samples/                      # fichiers d'exemple valides et invalides
└── webapp/
    ├── Dockerfile, requirements.txt, app.py
    ├── worker.py                     # analyse périodique des alertes (service alert-worker)
    └── backend/
        ├── config.py, extensions.py  # configuration et connexions aux services
        ├── openapi.yaml              # spécification de l'API
        ├── routes/                   # health, auth, pages, upload, search, api, alerts, docs
        ├── services/                 # validation, ingestion, search, logs, stats, auth,
        │                             # alerts, notify, inbox, audit, reports, export, facets, kibana
        ├── templates/, static/       # pages HTML, CSS et JavaScript
```

## Modèle de données Elasticsearch

| Champ | Type | Description |
|---|---|---|
| `@timestamp`, `timestamp` | date | Date et heure de l'événement |
| `ip_source` | ip | Adresse IP à l'origine de l'action |
| `utilisateur` | keyword | Utilisateur concerné |
| `type_evenement` | keyword | Type d'action enregistrée |
| `resultat` | keyword | Succès ou échec |
| `niveau` | keyword | Gravité : faible, moyen, élevé |
| `ressource`, `service` | keyword | Ressource et service concernés |
| `description` | text | Message descriptif |
| `source_file` | keyword | Fichier d'origine de l'événement |
| `geoip.*` | keyword / geo_point | Pays et coordonnées déduits de l'IP |

Les événements valides sont indexés dans `security_logs-AAAA.MM` (un index par mois). Les lignes qui ne peuvent pas être analysées sont redirigées vers `logs_parse_errors`.

## Notes et limites

- La sécurité native d'Elasticsearch et de Kibana (xpack) est **désactivée**. L'authentification est assurée par l'application Flask et les services de données ne sont joignables que depuis la machine locale (`127.0.0.1`) ou le réseau Docker. En production, il faudrait activer la sécurité Elastic (TLS, comptes) ou placer Kibana derrière un reverse proxy authentifié ; l'application n'est pas servie en HTTPS dans cet environnement.
- Un fichier envoyé deux fois est indexé deux fois : il n'existe pas encore de détection des fichiers déjà importés.
- Le statut d'un import est calculé à la demande, lorsqu'on le consulte ; le filtre de statut de l'historique s'appuie sur le dernier statut connu.
- L'historique des recherches ne contient que les recherches faites après son introduction : les anciennes entrées, sans compte associé, ne sont visibles dans aucune liste.
- Chart.js (licence MIT) est fourni avec l'application dans `static/vendor/` : aucune ressource n'est chargée depuis Internet.
- Les résultats de recherche et les statistiques peuvent avoir jusqu'à 60 et 30 secondes de retard à cause du cache.
- Le tri par gravité est alphabétique (`eleve`, `faible`, `moyen`) et non par niveau de criticité.
- Les fichiers déposés par l'application appartiennent à l'utilisateur root sur la machine hôte, car ils sont créés depuis le conteneur.
- Le format JSON accepté est uniquement le NDJSON.
- Le filtre de types de la boîte de dialogue d'import (`accept`) n'est qu'une indication du navigateur, certains environnements (Firefox sous Linux) l'ignorent. Le contrôle fiable est fait par la page (refus immédiat) et par le serveur (code 415).
- Seuls deux comptes sont créés automatiquement. L'administrateur crée des comptes depuis la page `/utilisateurs` (ou `POST /api/v1/users`), mais ne peut pas encore les supprimer ni réinitialiser le mot de passe d'un autre utilisateur.
- Une alerte « connexions échouées » exige 5 échecs dans la fenêtre (5 minutes par défaut) : des échecs étalés sur plusieurs jours ne déclenchent pas cette règle.

## Feuille de route

| Semaine | Contenu | État |
|---|---|---|
| 1 | Analyse : cahier des charges | Terminé |
| 2 | Conception : architecture, modèle de données, maquettes | Terminé |
| 3 | Environnement Docker, pipelines Logstash, index Elasticsearch | Terminé |
| 4 | Backend Flask : import, recherche, API REST, Swagger, tests | Terminé |
| 5 | Authentification, interface web, dashboard Kibana, recherche et export, alertes | Terminé |
| 6 | Détection ML, tests, CI/CD, documentation | À venir |

## Auteur

Eya Guizani, IT Business School.
