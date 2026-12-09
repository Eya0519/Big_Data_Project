"""Générateur de flux de démonstration : publie en continu des événements de sécurité dans Kafka.

Usage (dans Docker) : docker compose --profile demo up -d log-generator
Variables : KAFKA_BOOTSTRAP (kafka:9092), KAFKA_TOPIC (securelog.events), GEN_RATE (événements/seconde, 2),
GEN_BURST_EVERY (secondes entre deux attaques simulées, 90 ; 0 = aucune).

Toutes les ``GEN_BURST_EVERY`` secondes, une IP publique tente 6 connexions échouées de suite : de quoi déclencher la
règle « tentatives de connexion répétées », le blocage automatique de l'IP et les notifications.
"""
import json
import os
import random
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from faker import Faker  # noqa: E402

from gen_logs import event, random_event  # noqa: E402


def world(fake, users=20, ips=40):
    """Comptes et adresses utilisés pour le trafic normal."""
    return [fake.user_name() for _ in range(users)] + ["admin", "root"], [fake.ipv4_public() for _ in range(ips)]


def normal_events(now, users, ips, rate):
    """Environ ``rate`` événements normaux pour cette seconde (au moins 0)."""
    count = int(rate) + (1 if random.random() < rate - int(rate) else 0)
    return [random_event(now, users, ips) for _ in range(count)]


def brute_force(now, ip, attempts=6):
    """Rafale d'échecs d'authentification depuis une même IP."""
    return [event(now, ip, "admin", "authentication", False, "eleve", "/login", "auth-service",
                  "Echec d'authentification pour admin") for _ in range(attempts)]


def stamp(ev, now):
    """Horodate l'événement à l'instant de l'envoi (UTC, millisecondes)."""
    ev["timestamp"] = now.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return ev


def main():
    from kafka import KafkaProducer
    from kafka.errors import NoBrokersAvailable

    bootstrap = os.environ.get("KAFKA_BOOTSTRAP", "kafka:9092")
    topic = os.environ.get("KAFKA_TOPIC", "securelog.events")
    rate = float(os.environ.get("GEN_RATE", "2"))
    burst_every = int(os.environ.get("GEN_BURST_EVERY", "90"))
    producer = None
    while producer is None:
        try:
            producer = KafkaProducer(bootstrap_servers=bootstrap,
                                     value_serializer=lambda v: json.dumps(v).encode("utf-8"))
        except NoBrokersAvailable:
            print("Kafka pas encore prêt, nouvel essai dans 3 s…", flush=True)
            time.sleep(3)
    fake = Faker()
    users, ips = world(fake)
    print(f"Flux démarré : {rate} événement(s)/s vers {topic} ({bootstrap})", flush=True)
    last_burst = time.monotonic()
    while True:
        now = datetime.now(timezone.utc)
        batch = normal_events(now, users, ips, rate)
        if burst_every and time.monotonic() - last_burst >= burst_every:
            last_burst = time.monotonic()
            ip = fake.ipv4_public()
            batch += brute_force(now, ip)
            print(f"Attaque simulée depuis {ip}", flush=True)
        for ev in batch:
            producer.send(topic, stamp(ev, datetime.now(timezone.utc)))
        producer.flush()
        time.sleep(1)


if __name__ == "__main__":
    main()
