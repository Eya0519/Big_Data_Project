"""Export CSV des résultats d'une recherche.

L'export reprend les filtres de la recherche (jamais la pagination) et renvoie au plus
``MAX_ROWS`` lignes (limite de fenêtre d'Elasticsearch). Les cellules qui commencent par
``= + - @`` sont neutralisées pour qu'Excel ou LibreOffice ne les exécutent pas comme formules.
"""
import csv
import io

from . import search as search_svc

MAX_ROWS = 10000
CHUNK = 1000
COLUMNS = [("timestamp", "Date et heure"), ("ip_source", "Adresse IP"), ("utilisateur", "Utilisateur"),
           ("type_evenement", "Type"), ("resultat", "Résultat"), ("niveau", "Gravité"),
           ("ressource", "Ressource"), ("service", "Service"), ("pays", "Pays"),
           ("description", "Description"), ("source_file", "Fichier source")]
DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value):
    """Texte de la cellule, préfixé d'une apostrophe s'il pourrait être pris pour une formule."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(DANGEROUS) else text


def _line(values):
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\r\n").writerow(values)
    return buf.getvalue()


def pages(params):
    """Parcourt les résultats par blocs de ``CHUNK`` lignes (jusqu'à ``MAX_ROWS``).

    Le premier bloc est lu tout de suite : si Elasticsearch est en panne, l'erreur remonte avant
    l'envoi de la réponse et la route peut répondre 503.
    """
    first = search_svc.run_search({**params, "page": 1, "size": CHUNK})
    total = min(first["total"], MAX_ROWS)

    def rest():
        yield first["results"]
        fetched, page = len(first["results"]), 1
        while fetched < total:
            page += 1
            batch = search_svc.run_search({**params, "page": page, "size": CHUNK})["results"]
            if not batch:
                return
            fetched += len(batch)
            yield batch
    return total, rest()


def stream_csv(batches):
    """Génère le fichier CSV (BOM UTF-8 pour qu'Excel affiche correctement les accents)."""
    yield "﻿" + _line([label for _, label in COLUMNS])
    for batch in batches:
        for row in batch:
            yield _line([safe_cell(row.get(key)) for key, _ in COLUMNS])
