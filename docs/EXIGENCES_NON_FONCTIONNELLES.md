# Traçabilité des exigences non fonctionnelles

Pour chaque exigence du cahier des charges (section 7), ce document indique **comment elle est assurée**, **où le vérifier** et **ce qui reste une limite**. Les tests cités se lancent avec `pytest -q`.

## 1. Sécurité

| Exigence | Moyen mis en œuvre | Preuve | Limite assumée |
|---|---|---|---|
| Accès réservé aux utilisateurs authentifiés | Protection globale : toutes les routes exigent une session, sauf une liste blanche (`/health`, `/login`, `/apidocs`, `/openapi.yaml`, fichiers statiques) | `test_api_requires_login`, `test_upload_requires_login`, `test_pages_redirect_to_login_when_signed_out`, `test_public_routes_need_no_login` | — |
| Séparation des rôles (administrateur / analyste) | Décorateur `require_role` : 403 pour un analyste sur les routes d'administration ; règles en lecture seule pour l'analyste, y compris dans l'interface | `test_analyst_cannot_use_admin_routes`, `test_only_admin_can_edit_rules`, `test_rules_page_is_read_only_for_analyst` | Deux rôles seulement |
| Protection des mots de passe | Hachage scrypt, jamais stocké en clair ; mot de passe de 8 caractères minimum | `test_password_is_stored_hashed`, `test_create_user_validation` | — |
| Changement de mot de passe sûr | Le mot de passe actuel est exigé ; le nouveau fait 8 caractères au moins et diffère de l'actuel ; les erreurs sur l'actuel comptent comme des échecs de connexion (blocage après 5, code 429) ; la session est renouvelée ; l'événement est journalisé sans jamais écrire le mot de passe | `test_change_password_replaces_the_old_one`, `test_change_password_refuses_bad_requests`, `test_wrong_current_password_is_limited_after_five_tries`, `test_password_change_is_audited` | Pas de réinitialisation d'un mot de passe oublié (l'administrateur ne peut pas encore le faire pour un autre compte) |
| Résistance au force brute sur la connexion | Verrouillage après 5 échecs en 15 minutes (compteur Redis, par IP et par compte) ; message identique pour un compte inconnu et un mauvais mot de passe (pas d'énumération de comptes) | `test_account_locks_after_five_failures`, `test_login_wrong_password_and_unknown_email_give_same_message` | Pas de limitation de débit sur les autres routes |
| Sessions | Cookie `HttpOnly` (illisible par JavaScript) et `SameSite=Lax` (limite le CSRF), durée de 8 h, clé secrète obligatoire : l'application refuse de démarrer sans elle | `test_login_success_opens_session`, `test_logout_ends_session`, `test_deleted_account_loses_access`, `test_missing_secret_key_refuses_to_start` | Cookie non `Secure` : l'application est servie en HTTP en local (HTTPS à prévoir en production) |
| Redirection de connexion sûre | La redirection après connexion reste sur le site (pas de redirection ouverte) | `test_login_redirect_stays_on_site` | — |
| Injection de scripts (XSS) | Les pages construisent le DOM avec `textContent` ; aucune donnée de log n'est insérée comme HTML | Revue du code `static/js/` ; aucun `innerHTML` avec des données | Pas d'en-tête `Content-Security-Policy` |
| Injection de formules dans l'export CSV | Les cellules commençant par `=`, `+`, `-`, `@`, tabulation ou retour chariot sont préfixées d'une apostrophe | `test_safe_cell`, `test_export_csv_content_and_headers` | — |
| Fichiers importés | Extension et contenu validés (colonnes, dates ISO 8601, adresses IP) ; nom de fichier assaini (`secure_filename`) et préfixé d'un identifiant unique ; dépôt atomique ; taille limitée à 100 Mo | `tests/test_validation.py`, import de fichiers invalides dans `test_integration.py` (415, 422, 413) | Pas d'analyse antivirus |
| Traçabilité des actions | Journal d'audit dans MongoDB (`audit_events`) : connexions réussies, échouées et verrouillées, déconnexions, imports, exports (avec filtres), analyses, changements de statut, modifications de règles, créations d'utilisateurs | `test_login_events_are_audited`, `test_export_is_audited_with_filters`, `test_status_change_validation_and_audit`, `test_analysis_is_audited` | Le journal est en lecture seule dans l'application, mais MongoDB lui-même n'est pas rendu inaltérable (pas de signature ni de chaînage des entrées) |
| Journal d'audit consultable | Page `/audit` et API `/api/v1/audit` (administrateur) : filtres par événement, compte, IP et période, pagination, export CSV (formules neutralisées, export lui-même journalisé) | `test_audit_filters`, `test_audit_pagination`, `test_audit_export_is_csv_filtered_audited_and_formula_safe`, `test_importing_a_file_is_audited` | Lecture seule ; limité à 10 000 lignes à l'export |
| Rapport mensuel de conformité (RM-05) | Page `/rapports` et API `/api/v1/reports/monthly` : authentifications, alertes, imports, audit, points de contrôle ; impression PDF et CSV ; chaque génération est journalisée | `test_report_content`, `test_report_checks_say_what_was_found`, `test_empty_month_gives_zeroes_and_no_division_error`, `test_report_csv_and_audit` | Les points de contrôle constatent, ils ne remplacent pas un audit ; mois civil en UTC |
| Exposition réseau | Elasticsearch, Kibana, MongoDB et Redis sont publiés sur `127.0.0.1` uniquement ; MongoDB et Redis protégés par mot de passe ; secrets dans `.env`, exclu de Git | `docker-compose.yml`, `.gitignore`, `.env.example` | **La sécurité native d'Elasticsearch et de Kibana est désactivée** : Kibana n'a pas de connexion propre. L'authentification est assurée par l'application, et les services de données ne sont pas joignables depuis le réseau. En production : sécurité Elastic (TLS, comptes) ou reverse proxy authentifié |

## 2. Confidentialité

| Exigence | Moyen mis en œuvre | Preuve | Limite assumée |
|---|---|---|---|
| Les logs ne sont consultables que par des personnes autorisées | Voir « Accès réservé » ci-dessus ; le dashboard Kibana n'est affiché que dans une page protégée | `test_pages_redirect_to_login_when_signed_out` | Kibana lui-même reste ouvert à qui accède à la machine locale |
| Pas de secret dans le dépôt | Mots de passe et clé de session lus dans `.env` ; `.env.example` ne contient que des valeurs fictives | `git ls-files` ne contient pas `.env` | — |
| Transparence envers l'utilisateur | La page Profil affiche les dix derniers événements du compte, dont les tentatives de connexion échouées, pour détecter un usage suspect ; chacun ne voit que ses propres événements | `test_activity_lists_only_own_events_newest_first`, `test_activity_does_not_show_other_accounts` | — |
| Pas de fuite d'information dans les erreurs | Messages de connexion identiques ; erreurs de service renvoyées en 503 sans détail technique | `test_login_wrong_password_and_unknown_email_give_same_message`, `test_analysis_failure_returns_503` | — |
| Exports contrôlés | Export réservé aux utilisateurs connectés, limité à 10 000 lignes et journalisé | `test_export_requires_login`, `test_export_is_audited_with_filters` | — |

## 3. Ergonomie

| Exigence | Moyen mis en œuvre | Preuve | Limite assumée |
|---|---|---|---|
| Interface fidèle aux maquettes validées | Pages réalisées d'après le prototype Figma (connexion, dashboard, import, recherche, alertes, règles) avec une mise en page commune ; la page Profil, absente des maquettes, reprend les mêmes composants | Captures comparées aux maquettes dans le compte rendu | La page Profil n'existe pas dans les maquettes |
| Navigation claire | Menu latéral avec page active, fil d'Ariane, rôle affiché, pied de page sur chaque écran, page 404 personnalisée (une page « Accès refusé » lisible pour la page réservée à l'administrateur), entrée « Utilisateurs » visible seulement pour l'administrateur | `test_active_menu_item_follows_the_page`, `test_role_badge_shows_the_role`, `test_every_page_has_the_footer`, `test_unknown_page_shows_the_custom_404_page`, `test_menu_entry_is_shown_to_the_administrator_only` | — |
| Retour utilisateur compréhensible | Erreurs d'import avec numéro de ligne ; message clair si Kibana est indisponible ; filtres et tri sur la recherche, les alertes et l'historique des imports ; historique des recherches qui permet de les relancer ; recherche par adresse IP | `test_kibana_missing_shows_message_not_error`, `test_login_form_shows_error_in_html` | — |
| Choix du type de fichier à l'import | Sélecteur CSV / JSON, filtre de la boîte de dialogue, refus immédiat d'un mauvais type | `test_import_page_has_type_selector_and_file_filter` | Le filtre de la boîte de dialogue dépend du navigateur (Firefox sous Linux l'ignore) ; le contrôle fiable est celui de la page et du serveur (415) |
| API documentée | Swagger interactif sur `/apidocs`, spécification OpenAPI 3.0 validée | `http://localhost:8000/apidocs` | — |

## 4. Fiabilité

| Exigence | Moyen mis en œuvre | Preuve | Limite assumée |
|---|---|---|---|
| Reprise automatique des services | `restart: unless-stopped` sur tous les services | `docker-compose.yml` | Une seule instance de chaque service |
| Démarrage ordonné | Contrôles de santé (`healthcheck`) sur chaque service ; l'application attend les bases | `docker compose ps` (tous `healthy`) | — |
| Surveillance de l'état | Route publique `/health` : état et latence d'Elasticsearch, MongoDB et Redis | `curl localhost:8000/health` | — |
| Dégradation maîtrisée | Si Elasticsearch, Redis ou Kibana tombe, l'application répond 503 ou affiche un message au lieu de planter | `test_export_unavailable_returns_503`, `test_analysis_failure_returns_503`, `test_kibana_missing_shows_message_not_error` | — |
| Données invalides isolées | Les lignes non analysables vont dans l'index `logs_parse_errors`, le statut de l'import devient `partial` | `test_integration.py` | — |
| Pas d'alerte en double, pas de perte de statut | Empreinte unique par alerte (`upsert`) : relancer l'analyse ne recrée rien et ne remet pas le statut à zéro | `test_analyze_creates_alerts_without_duplicates`, `test_rerun_keeps_status` | — |
| Alertes traitées sans intervention | Service `alert-worker` séparé qui analyse les règles toutes les minutes (verrou Redis commun avec le bouton manuel, un échec n'arrête pas le worker) ; dernier passage affiché dans la page Alertes | `test_worker_run_records_its_heartbeat`, `test_worker_survives_a_failing_analysis`, `test_worker_skips_when_an_analysis_is_running` | Un seul worker ; une alerte apparaît au plus une minute après l'arrivée des événements indexés |
| Notifications maîtrisées | Discord par webhook : une notification par alerte, délai de rappel par règle, sourdine, 10 messages au plus par analyse, nouvel essai si Discord est indisponible ; messages sans mention possible | `test_new_alerts_are_notified_once`, `test_growing_alert_is_reminded_only_after_cooldown`, `test_silenced_rule_creates_alerts_without_notifying_then_notifies_after`, `test_notifications_per_analysis_are_capped`, `test_discord_failure_is_retried_at_next_analysis` | Un seul canal (Discord) |
| Notifications dans l'application | Cloche dans l'en-tête de chaque page (nombre de non lues, liste, « marquer comme lu »), API `/api/v1/notifications` ; état « lu » propre à chaque compte ; suppression automatique après 30 jours | `test_each_new_alert_creates_one_notification`, `test_read_state_is_per_account`, `test_every_page_has_the_bell` | Mise à jour toutes les 30 secondes (pas de push temps réel) |
| Webhook générique | JSON stable envoyé en POST à l'adresse configurée, signé en HMAC-SHA256 si un secret est défini ; canaux indépendants (la panne de l'un ne bloque pas les autres) | `test_generic_webhook_receives_a_stable_json`, `test_generic_webhook_is_signed_when_a_secret_is_set`, `test_channels_are_independent` | Pas de nouvel essai différé au-delà de l'analyse suivante |
| Pas d'inondation à l'activation d'un canal | Les alertes d'avant l'activation d'un canal ne sont pas renvoyées | `test_alerts_from_before_the_feature_do_not_flood_the_bell`, `test_enabling_an_external_channel_later_does_not_send_the_backlog` | — |
| Secret du webhook protégé | Adresse dans `.env` uniquement ; jamais renvoyée par l'API ni journalisée ; seuls les hôtes Discord en HTTPS sont acceptés (pas de redirection du serveur vers une adresse arbitraire) | `test_webhook_is_never_returned_by_the_api`, `test_send_errors_never_reveal_the_webhook`, `test_send_refuses_missing_or_foreign_webhook` | — |
| Règle vérifiable avant activation | Essai à blanc sans effet de bord, avec les paramètres proposés | `test_dry_run_counts_without_creating_or_notifying`, `test_dry_run_uses_proposed_parameters_not_saved_ones` | — |
| Suivi du traitement | Délai moyen de résolution affiché dans la page Alertes | `test_mttr_is_the_average_time_to_resolution` | Calculé sur les alertes résolues uniquement |
| Pas d'analyses simultanées | Verrou Redis et verrou de processus : une seconde demande reçoit 409 | `test_concurrent_analysis_returns_409` | — |
| Qualité vérifiée automatiquement | 354 tests (unitaires sans Docker et d'intégration) | `pytest -q` | GitHub Actions (`.github/workflows/ci.yml`), couverture 88 % |
| Persistance des données | Volumes Docker pour Elasticsearch, MongoDB et Redis | `docker compose down` puis `up` conserve les données | Pas de sauvegarde automatisée |

## 5. Performance

| Exigence | Moyen mis en œuvre | Preuve | Limite assumée |
|---|---|---|---|
| Recherche rapide | Index Elasticsearch typés (template : `ip`, `keyword`, `date`), pagination (100 par page au maximum), cache Redis de 60 s ; statistiques en cache 30 s | Champ `cached` des réponses ; `/health` indique la latence | Résultats limités aux 10 000 premiers par pagination ; **temps de réponse chiffré à mesurer en semaine 6** |
| Export sans saturer la mémoire | Lecture et écriture par blocs de 1 000 lignes, plafond de 10 000 lignes | `test_export_reads_several_chunks` | — |
| Analyse des alertes bornée | Lecture en flux (`scan`) avec un plafond de 100 000 événements par règle ; exécution en arrière-plan après un import | `services/alerts.py` | Au-delà du plafond, des événements anciens ne sont pas analysés |
| Import volumineux | Taille limitée à 100 Mo, ingestion asynchrone par Logstash, statut consultable | `test_integration.py` | — |

## 6. Évolutivité

| Exigence | Moyen mis en œuvre | Preuve | Limite assumée |
|---|---|---|---|
| Ajout de nouveaux services ou composants | Architecture en conteneurs découplés (Docker Compose) ; l'application ne dépend des autres services que par leur nom et leur configuration | `docker-compose.yml`, `config.py` | — |
| Ajout de nouvelles règles de détection | Règles stockées en base et modifiables sans redéploiement ; une règle se déclare dans `DEFAULT_RULES` avec sa fonction de détection ; emplacement réservé à la détection d'anomalies par apprentissage automatique | `test_rules_listed_with_defaults_and_descriptions`, `test_existing_rule_is_not_overwritten_by_defaults` | — |
| Croissance du volume de logs | Un index Elasticsearch par mois (`security_logs-AAAA.MM`) | Modèle de données du README | Un seul nœud Elasticsearch ; le passage à plusieurs nœuds demande de la configuration |
| Nouveaux formats ou clients | API REST versionnée (`/api/v1`) et spécifiée en OpenAPI | `openapi.yaml` | — |
| Reproductibilité du déploiement | Tout démarre avec `docker compose up -d --build` ; le dashboard Kibana se recrée avec `./scripts/kibana_import.sh` | README, scripts `kibana_*.sh` | Essai sur machine vierge à faire en semaine 6 |

## Limites à présenter honnêtement à l'oral

1. **Elastic Security désactivée.** Choix de simplicité pour l'environnement de développement, compensé par l'authentification applicative et par l'isolation des services sur `127.0.0.1`. Ce n'est pas suffisant pour une mise en production.
2. **HTTP uniquement.** Le cookie de session n'est donc pas marqué `Secure`.
3. **Pas d'en-têtes de sécurité HTTP** (Content-Security-Policy, X-Frame-Options côté application) ni de limitation de débit générale.
4. **Performance non chiffrée pour l'instant** : un benchmark est prévu en semaine 6.
5. **Une seule instance** de chaque service : la reprise automatique existe, la haute disponibilité non.
