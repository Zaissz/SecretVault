import os
import secrets
from flask import Flask, redirect, render_template_string, request, url_for
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

from database import close_db, has_any_user, init_db
from routes.auth import auth_bp
from routes.files import files_bp
from routes.notes import notes_bp

app = Flask(__name__)

secret = os.environ.get("SECRET_KEY")
if not secret:
    secret = secrets.token_hex(32)
app.secret_key = secret

app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

use_https = os.environ.get("USE_HTTPS", "0") == "1"
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=use_https,
    PERMANENT_SESSION_LIFETIME=3600 * 8,
)

csrf = CSRFProtect(app)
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