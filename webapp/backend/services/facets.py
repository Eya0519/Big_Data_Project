"""Valeurs proposées dans les filtres de la page de recherche (types d'événements, services)."""
from .. import extensions as ext
from ..config import Config


def get_facets():
    """Valeurs distinctes des champs filtrables, tirées des données réellement indexées."""
    res = ext.es.search(index=Config.ES_INDEX, size=0, aggs={
        "types": {"terms": {"field": "type_evenement", "size": 50}},
        "services": {"terms": {"field": "service", "size": 50}},
    })
    aggs = res.get("aggregations", {})
    return {"types": [b["key"] for b in aggs.get("types", {}).get("buckets", [])],
            "services": [b["key"] for b in aggs.get("services", {}).get("buckets", [])]}
