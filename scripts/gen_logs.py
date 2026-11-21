"""Generate fake security logs (CSV or NDJSON) with Faker.

Examples:
  python scripts/gen_logs.py --format csv  --count 1500 --output data/csv/security_logs.csv
  python scripts/gen_logs.py --format json --count 200  --output tests/samples/upload_demo.json --marker swaggerdemo
"""
import argparse
import csv
import json
import os
import random
from datetime import datetime, timedelta

from faker import Faker

FIELDS = ["timestamp", "ip_source", "utilisateur", "type_evenement", "resultat",
          "niveau", "ressource", "service", "description"]
TYPES = ["authentication", "sensitive_access", "firewall", "intrusion_attempt", "audit"]
WEIGHTS = [55, 15, 15, 10, 5]


def event(ts, ip, user, typ, ok, level, resource, service, description):
    return {"timestamp": ts.replace(microsecond=0).isoformat(), "ip_source": ip,
            "utilisateur": user, "type_evenement": typ,
            "resultat": "succes" if ok else "echec", "niveau": level,
            "ressource": resource, "service": service, "description": description}


def random_event(ts, users, ips):
    typ = random.choices(TYPES, weights=WEIGHTS)[0]
    ip, user = random.choice(ips), random.choice(users)

    if typ == "authentication":
        ok = random.random() < 0.75
        desc = f"Connexion reussie pour {user}" if ok else f"Echec d'authentification pour {user}"
        return event(ts, ip, user, typ, ok, "faible" if ok else "moyen", "/login", "auth-service", desc)

    if typ == "intrusion_attempt":
        kind = random.choice(["injection SQL", "brute force", "XSS", "scan de ports"])
        res = random.choice(["/login", "/api/users", "/search"])
        return event(ts, ip, user, typ, False, "eleve", res, "web-app",
                     f"Intrusion suspectee : {kind} sur {res}")

    if typ == "sensitive_access":
        res = random.choice(["/files/confidential.pdf", "/files/payroll.xlsx", "db_prod"])
        ok = random.random() < 0.85
        desc = f"Acces a {res} par {user}" + ("" if ok else " refuse")
        return event(ts, ip, user, typ, ok, "faible" if ok else "eleve", res,
                     "database" if res == "db_prod" else "file-server", desc)

    if typ == "firewall":
        blocked = random.random() < 0.3
        port = random.choice([22, 80, 443, 3306, 3389])
        desc = f"Connexion {'bloquee' if blocked else 'autorisee'} depuis {ip} vers le port {port}"
        return event(ts, ip, "-", typ, not blocked, "moyen" if blocked else "faible",
                     f"port {port}", "firewall", desc)

    admin = random.choice(["admin", "root"])
    action, res = random.choice([("Creation de compte", "/admin/users"),
                                 ("Modification de la configuration", "/admin/config"),
                                 ("Changement de role", "/admin/roles")])
    return event(ts, ip, admin, "audit", True, "faible", res, "admin-console", f"{action} par {admin}")


def main():
    ap = argparse.ArgumentParser(description="Generate fake security logs with Faker.")
    ap.add_argument("--format", choices=["csv", "json"], required=True)
    ap.add_argument("--count", type=int, default=1500, help="number of random events")
    ap.add_argument("--output", required=True)
    ap.add_argument("--start", default="2026-11-01", help="first day (YYYY-MM-DD)")
    ap.add_argument("--days", type=int, default=14)
    ap.add_argument("--marker", default="", help="word added to every description, easy to search")
    ap.add_argument("--seed", type=int, help="same seed = same file")
    ap.add_argument("--force", action="store_true", help="overwrite an existing file")
    a = ap.parse_args()

    if not a.output.endswith("." + a.format):
        ap.error(f"the output file name must end with .{a.format}")
    if os.path.exists(a.output) and not a.force:
        ap.error(f"{a.output} already exists (Logstash may be watching it): use a new name")

    if a.seed is not None:
        Faker.seed(a.seed)
        random.seed(a.seed)
    fake = Faker()
    users = [fake.user_name() for _ in range(20)] + ["admin", "root"]
    ips = [fake.ipv4_public() for _ in range(40)]
    attackers = [fake.ipv4_public() for _ in range(2)]

    start = datetime.fromisoformat(a.start)
    events = [random_event(start + timedelta(seconds=random.randint(0, a.days * 86400 - 1)), users, ips)
              for _ in range(a.count)]

    # brute-force bursts, the pattern the alert rule (5 failures) will look for
    for ip, n, ok_after in [(attackers[0], 8, True), (attackers[1], 6, False)]:
        when = start + timedelta(days=random.randint(0, a.days - 1), hours=3)
        for i in range(n):
            events.append(event(when + timedelta(seconds=15 * i), ip, "admin", "authentication",
                                False, "eleve", "/login", "auth-service",
                                "Echec d'authentification pour admin"))
        if ok_after:
            events.append(event(when + timedelta(seconds=15 * n), ip, "admin", "authentication",
                                True, "moyen", "/login", "auth-service",
                                "Connexion reussie pour admin apres echecs repetes"))

    if a.marker:
        for e in events:
            e["description"] += " " + a.marker
    events.sort(key=lambda e: e["timestamp"])

    os.makedirs(os.path.dirname(a.output) or ".", exist_ok=True)
    if a.format == "csv":
        with open(a.output, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(events)
    else:
        with open(a.output, "w", encoding="utf-8") as f:
            for e in events:
                f.write(json.dumps(e) + "\n")
    print(f"{len(events)} events written to {a.output} "
          f"({a.count} random + 15 brute-force events from {attackers[0]} and {attackers[1]})")


if __name__ == "__main__":
    main()
