import logging
import math
from datetime import datetime, timezone

from .. import extensions as ext

log = logging.getLogger(__name__)

FINAL = {"indexed"}
TIMEOUT_SECONDS = 120


def _count(index, field, name):
    res = ext.es.count(index=index, query={"term": {field: name}}, ignore_unavailable=True)
    return res["count"]


def refresh(doc):
    """Compare what Elasticsearch holds for this file with what was expected."""
    if doc["status"] in FINAL:
        return doc
    try:
        indexed = _count("security_logs*", "source_file", doc["stored_name"])
        errors = _count("logs_parse_errors", "source_file.keyword", doc["stored_name"])
    except Exception as exc:
        log.warning("status refresh failed: %s", type(exc).__name__)
        return doc

    done = indexed + errors
    if done >= doc["rows_expected"]:
        status = "indexed" if errors == 0 else "partial"
    else:
        age = (datetime.now(timezone.utc)
               - doc["uploaded_at"].replace(tzinfo=timezone.utc)).total_seconds()
        if age > TIMEOUT_SECONDS:
            status = "partial" if done else "failed"
        else:
            status = "processing" if done else "pending"

    update = {"status": status, "rows_indexed": indexed, "rows_errors": errors}
    if any(doc.get(k) != v for k, v in update.items()):
        ext.db.file_metadata.update_one({"_id": doc["_id"]}, {"$set": update})
        doc.update(update)
        if status in ("indexed", "partial"):
            from . import alerts as alerts_svc   # import tardif : évite une dépendance circulaire
            alerts_svc.trigger_after_import()    # analyse automatique des alertes (en arrière-plan)
    return doc


def serialize(doc):
    out = dict(doc)
    out["id"] = str(out.pop("_id"))
    out["uploaded_at"] = out["uploaded_at"].isoformat() + "Z"
    return out


# --- Liste des imports : filtres, tri et pagination ---------------------------------------------
STATUSES = ("pending", "processing", "indexed", "partial", "failed")
FILE_SORTS = {"date": "uploaded_at", "name": "original_name", "size": "size_bytes",
              "rows": "rows_indexed", "status": "status"}
MAX_FILES_PER_PAGE = 100


class ListError(ValueError):
    """Paramètres de liste invalides (réponse HTTP 400)."""


def _day(value, name, end=False):
    try:
        d = datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        raise ListError(f"« {name} » doit être une date AAAA-MM-JJ.")
    return d.replace(hour=23, minute=59, second=59, microsecond=999000) if end else d


def parse_list_params(args):
    """Lit et valide les paramètres de GET /api/v1/files (statut, période, tri, page, taille)."""
    status = (args.get("status") or "").strip()
    if status and status not in STATUSES:
        raise ListError("« status » doit valoir : " + ", ".join(STATUSES) + ".")
    sort, order = args.get("sort", "date"), args.get("order", "desc")
    if sort not in FILE_SORTS:
        raise ListError("« sort » doit valoir : " + ", ".join(FILE_SORTS) + ".")
    if order not in ("asc", "desc"):
        raise ListError("« order » doit valoir asc ou desc.")
    try:
        page, size = int(args.get("page", 1)), int(args.get("size", 50))
    except ValueError:
        raise ListError("« page » et « size » doivent être des entiers.")
    if page < 1 or not 1 <= size <= MAX_FILES_PER_PAGE:
        raise ListError(f"« page » doit être au moins 1 et « size » entre 1 et {MAX_FILES_PER_PAGE}.")
    p = {"sort": sort, "order": order, "page": page, "size": size}
    if status:
        p["status"] = status
    if (args.get("from") or "").strip():
        p["from"] = _day(args["from"].strip(), "from")
    if (args.get("to") or "").strip():
        p["to"] = _day(args["to"].strip(), "to", end=True)
    return p


def list_files(p):
    """Une page d'imports, avec leur statut actualisé, et le total correspondant aux filtres."""
    query = {}
    if "status" in p:
        query["status"] = p["status"]
    period = {}
    if "from" in p:
        period["$gte"] = p["from"]
    if "to" in p:
        period["$lte"] = p["to"]
    if period:
        query["uploaded_at"] = period
    direction = 1 if p["order"] == "asc" else -1
    sort = [(FILE_SORTS[p["sort"]], direction)]
    if p["sort"] != "date":
        sort.append(("uploaded_at", -1))
    total = ext.db.file_metadata.count_documents(query)
    docs = ext.db.file_metadata.find(query).sort(sort).skip((p["page"] - 1) * p["size"]).limit(p["size"])
    return {"files": [serialize(refresh(d)) for d in docs], "total": total, "page": p["page"],
            "size": p["size"], "pages": max(1, math.ceil(total / p["size"]))}
