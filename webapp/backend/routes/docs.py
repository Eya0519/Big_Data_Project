from pathlib import Path

from flask import Blueprint, Response

bp = Blueprint("docs", __name__)
SPEC = Path(__file__).resolve().parent.parent / "openapi.yaml"
UI_VERSION = "5.17.14"

PAGE = f"""<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <title>Security Monitor - API</title>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@{UI_VERSION}/swagger-ui.css">
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@{UI_VERSION}/swagger-ui-bundle.js"></script>
  <script>
    window.ui = SwaggerUIBundle({{ url: "/openapi.yaml", dom_id: "#swagger-ui", deepLinking: true }});
  </script>
</body>
</html>"""


@bp.route("/apidocs")
def apidocs():
    return Response(PAGE, mimetype="text/html")


@bp.route("/openapi.yaml")
def spec():
    return Response(SPEC.read_text(encoding="utf-8"), mimetype="application/yaml")
