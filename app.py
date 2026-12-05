import os
from pathlib import Path

from dotenv import load_dotenv

# .env neben app.py laden, damit app.py, manage.py und python app.py dieselbe Konfiguration sehen.
load_dotenv(Path(__file__).resolve().parent / ".env", override=False)

from markupsafe import Markup
from flask import Flask, redirect, render_template_string, request, url_for
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

from database import MAX_FILE_BYTES, close_db, has_any_user, init_db, sanitize_html
from routes.auth import auth_bp
from routes.files import files_bp
from routes.notes import notes_bp

app = Flask(__name__)

secret = os.environ.get("SECRET_KEY")
if not secret:
    raise RuntimeError("SECRET_KEY fehlt! Bitte als Umgebungsvariable oder in .env setzen.")
app.secret_key = secret

# Obergrenze fuer Requests (Uploads): Dateigroesse plus Puffer fuer Formulardaten.
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_BYTES + 1024 * 1024

# X-Forwarded-* nur vertrauen, wenn ein eigener Reverse Proxy davor steht (TRUST_PROXY=1).
# Sonst koennte jeder Client per X-Forwarded-For die Login-Sperre umgehen.
if os.environ.get("TRUST_PROXY", "0") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

def https_enabled() -> bool:
    """HTTPS gilt als aktiv, wenn USE_HTTPS=1 gesetzt ist oder ein Zertifikat (SSL_CERT und SSL_KEY) konfiguriert ist."""
    return os.environ.get("USE_HTTPS", "0") == "1" or bool(
        os.environ.get("SSL_CERT") and os.environ.get("SSL_KEY")
    )


use_https = https_enabled()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=use_https,
    PERMANENT_SESSION_LIFETIME=3600 * 8,
)

csrf = CSRFProtect(app)


@app.template_filter("sanitize")
def sanitize_filter(value):
    """Ersetzt `| safe`: Notizinhalt wird vor der Ausgabe immer durch den Sanitizer geleitet (auch Altbestand)."""
    return Markup(sanitize_html(value or ""))

app.teardown_appcontext(close_db)


@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    return render_template_string(
        """
        <h2>Ungültige oder fehlende Sicherheitsanfrage (CSRF)</h2>
        <p>{{ reason }}</p>
        <p><a href="{{ url_for('auth.login') }}">Zurück zum Login</a></p>
        """,
        reason=e.description,
    ), 400


@app.after_request
def set_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    if use_https:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.before_request
def enforce_initial_setup():
    if request.endpoint in ("auth.setup", "static"):
        return None
    if not has_any_user():
        return redirect(url_for("auth.setup"))
    return None


app.register_blueprint(auth_bp)
app.register_blueprint(notes_bp)
app.register_blueprint(files_bp)

init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
