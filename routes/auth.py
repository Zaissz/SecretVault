import sqlite3
from flask import Blueprint, abort, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from database import get_db, has_any_user, login_required, password_valid

auth_bp = Blueprint("auth", __name__)

AUTH_THEME_CSS = r"""
:root {
    --bg-body: #0f172a;
    --bg-surface: rgba(30, 41, 59, 0.88);
    --bg-surface-solid: #1e293b;
    --bg-hover: rgba(51, 65, 85, 0.85);
    --bg-selected: rgba(56, 189, 248, 0.16);
    --border-color: rgba(148, 163, 184, 0.2);
    --border-strong: rgba(148, 163, 184, 0.38);
    --text-primary: #f1f5f9;
    --text-secondary: #cbd5e1;
    --text-muted: #94a3b8;
    --accent: #38bdf8;
    --accent-hover: #0ea5e9;
    --accent-text: #0f172a;
    --danger: #f87171;
    --danger-border: rgba(248, 113, 113, 0.45);
    --success: #4ade80;
    --shadow-heavy: rgba(0, 0, 0, 0.55);
}
html.light-mode {
    --bg-body: #e2e8f0;
    --bg-surface: rgba(255, 255, 255, 0.88);
    --bg-surface-solid: #ffffff;
    --bg-hover: rgba(226, 232, 240, 0.92);
    --bg-selected: rgba(2, 132, 199, 0.14);
    --border-color: rgba(15, 23, 42, 0.14);
    --border-strong: rgba(15, 23, 42, 0.28);
    --text-primary: #0f172a;
    --text-secondary: #334155;
    --text-muted: #475569;
    --accent: #0284c7;
    --accent-hover: #0369a1;
    --accent-text: #ffffff;
    --danger: #dc2626;
    --danger-border: rgba(220, 38, 38, 0.35);
    --success: #16a34a;
    --shadow-heavy: rgba(15, 23, 42, 0.16);
}
* { box-sizing: border-box; }
body {
    font-family: 'Segoe UI Variable', 'Segoe UI', system-ui, sans-serif;
    background: var(--bg-body);
    color: var(--text-primary);
    margin: 0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
    transition: background-color 0.25s ease, color 0.25s ease;
}
.auth-card {
    width: 100%;
    max-width: 430px;
    background: var(--bg-surface);
    backdrop-filter: blur(14px);
    border: 1px solid var(--border-color);
    border-radius: 12px;
    padding: 24px;
    box-shadow: 0 18px 42px var(--shadow-heavy);
}
.auth-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 14px;
}
.brand-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 0.78rem;
    font-weight: 700;
    color: var(--accent);
    background: var(--bg-selected);
    border: 1px solid var(--border-strong);
    padding: 4px 10px;
    border-radius: 999px;
}
.theme-mini-btn {
    background: var(--bg-surface-solid);
    color: var(--text-secondary);
    border: 1px solid var(--border-color);
    border-radius: 6px;
    padding: 5px 9px;
    font-size: 0.78rem;
    font-weight: 600;
    cursor: pointer;
}
.theme-mini-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
    border-color: var(--border-strong);
}
h1 { margin: 0 0 6px; font-size: 1.2rem; font-weight: 700; color: var(--text-primary); }
.subtitle { margin: 0 0 18px; font-size: 0.86rem; color: var(--text-muted); line-height: 1.45; }
.alert-error, .alert-success {
    background: var(--bg-surface-solid);
    padding: 10px 12px;
    border-radius: 8px;
    font-size: 0.84rem;
    font-weight: 600;
    margin-bottom: 14px;
}
.alert-error { border: 1px solid var(--danger-border); color: var(--danger); }
.alert-success { border: 1px solid var(--success); color: var(--success); }
label { display: block; font-size: 0.84rem; color: var(--text-secondary); margin-bottom: 5px; font-weight: 500; }
input {
    width: 100%;
    padding: 9px 11px;
    margin-bottom: 13px;
    border-radius: 6px;
    border: 1px solid var(--border-color);
    background: var(--bg-surface-solid);
    color: var(--text-primary);
    font-family: inherit;
    font-size: 0.9rem;
}
input:focus { outline: none; border-color: var(--accent); }
.pw-rules {
    list-style: none;
    padding: 10px 12px;
    margin: -4px 0 14px;
    background: var(--bg-body);
    border: 1px solid var(--border-color);
    border-radius: 8px;
    font-size: 0.8rem;
}
.pw-rules li { display: flex; align-items: center; gap: 7px; color: var(--text-muted); padding: 2px 0; transition: color 0.15s ease; }
.pw-rules li.valid { color: var(--success); font-weight: 600; }
.btn-save {
    width: 100%;
    padding: 10px 14px;
    background: var(--accent);
    color: var(--accent-text);
    font-weight: 600;
    border: none;
    border-radius: 6px;
    cursor: pointer;
    font-size: 0.92rem;
    transition: background-color 0.14s ease;
}
.btn-save:hover { background: var(--accent-hover); }
.auth-extra-actions { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 12px; }
.btn-secondary {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 100%;
    padding: 9px 12px;
    margin-top: 10px;
    background: var(--bg-surface-solid);
    color: var(--text-secondary);
    border: 1px solid var(--border-color);
    border-radius: 6px;
    text-decoration: none;
    font-size: 0.84rem;
    font-weight: 600;
    transition: background-color 0.14s ease, border-color 0.14s ease, color 0.14s ease;
}
.auth-extra-actions .btn-secondary { margin-top: 0; }
.btn-secondary:hover { background: var(--bg-hover); color: var(--text-primary); border-color: var(--accent); }
"""

THEME_TOGGLE_JS = r"""
const rootEl = document.documentElement;
const themeBtn = document.getElementById("auth-theme-btn");
function syncThemeLabel() {
    if (!themeBtn) return;
    const isLight = rootEl.classList.contains("light-mode");
    themeBtn.textContent = isLight ? "☀️ Light" : "🌙 Dark";
}
syncThemeLabel();
if (themeBtn) {
    themeBtn.addEventListener("click", () => {
        const isLight = rootEl.classList.toggle("light-mode");
        localStorage.setItem("theme", isLight ? "light" : "dark");
        syncThemeLabel();
    });
}
"""

PW_CHECKLIST_HTML = r"""
<ul class="pw-rules">
    <li id="rule-length"><span class="rule-icon">○</span> Mindestens 10 Zeichen</li>
    <li id="rule-upper"><span class="rule-icon">○</span> Mindestens ein Großbuchstabe (A–Z)</li>
    <li id="rule-lower"><span class="rule-icon">○</span> Mindestens ein Kleinbuchstabe (a–z)</li>
    <li id="rule-digit"><span class="rule-icon">○</span> Mindestens eine Zahl (0–9)</li>
    <li id="rule-special"><span class="rule-icon">○</span> Mindestens ein Sonderzeichen (!@#$…)</li>
</ul>
"""

PW_MATCH_HTML = r"""
<ul class="pw-rules">
    <li id="rule-match"><span class="rule-icon">○</span> Passwörter stimmen überein</li>
</ul>
"""

PW_LIVE_JS = r"""
function setRuleState(id, ok) {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.toggle("valid", ok);
    el.querySelector(".rule-icon").textContent = ok ? "✓" : "○";
}
function bindLivePasswordValidation(pwId, confirmId) {
    const pwInput = document.getElementById(pwId);
    const pwConfirmInput = document.getElementById(confirmId);
    function validateLive() {
        const pw = pwInput.value;
        const confirmPw = pwConfirmInput.value;
        setRuleState("rule-length", pw.length >= 10);
        setRuleState("rule-upper", /[A-ZÄÖÜ]/.test(pw));
        setRuleState("rule-lower", /[a-zäöüß]/.test(pw));
        setRuleState("rule-digit", /\d/.test(pw));
        setRuleState("rule-special", /[^A-Za-zÄÖÜäöüß0-9]/.test(pw));
        setRuleState("rule-match", pw.length > 0 && pw === confirmPw);
    }
    pwInput.addEventListener("input", validateLive);
    pwConfirmInput.addEventListener("input", validateLive);
}
"""


@auth_bp.route("/setup", methods=["GET", "POST"])
def setup():
    if has_any_user():
        abort(404)

    error = None
    username_val = ""

    if request.method == "POST":
        username_val = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        password_confirm = request.form.get("password_confirm", "")

        if len(username_val) < 3:
            error = "Der Benutzername muss mindestens 3 Zeichen lang sein."
        elif not password_valid(password):
            error = "Bitte erfülle alle Passwort-Mindestanforderungen."
        elif password != password_confirm:
            error = "Die beiden Passwörter stimmen nicht überein."
        else:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')",
                    (username_val, generate_password_hash(password)),
                )
                db.commit()
            except sqlite3.IntegrityError:
                error = "Benutzername existiert bereits."
            else:
                new_user = db.execute(
                    "SELECT id, username FROM users WHERE username = ?", (username_val,)
                ).fetchone()
                session.clear()
                session.permanent = True
                session["user_id"] = new_user["id"]
                session["username"] = new_user["username"]
                return redirect(url_for("notes.dashboard"))

    return render_template_string(
        r"""
        <!DOCTYPE html>
        <html lang="de">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>SecretVault - Ersteinrichtung</title>
            <script>if (localStorage.getItem("theme") === "light") document.documentElement.classList.add("light-mode");</script>
            <style>""" + AUTH_THEME_CSS + r"""</style>
        </head>
        <body>
            <main class="auth-card">
                <div class="auth-top">
                    <span class="brand-badge">🔐 SecretVault • Ersteinrichtung</span>
                    <button type="button" class="theme-mini-btn" id="auth-theme-btn">🌙 / ☀️</button>
                </div>
                <h1>Admin-Account anlegen</h1>
                <p class="subtitle">Es ist noch kein Benutzer vorhanden. Lege deinen ersten Administrator an – danach wird diese Seite gesperrt.</p>
                {% if error %}<div class="alert-error">{{ error }}</div>{% endif %}
                <form method="post" autocomplete="off">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <label for="username">Benutzername</label>
                    <input id="username" name="username" value="{{ username_val }}" placeholder="Mindestens 3 Zeichen" required>
                    <label for="password">Passwort</label>
                    <input id="password" name="password" type="password" placeholder="Sicheres Admin-Passwort" required>
                    """ + PW_CHECKLIST_HTML + r"""
                    <label for="password_confirm">Passwort wiederholen</label>
                    <input id="password_confirm" name="password_confirm" type="password" placeholder="Passwort bestätigen" required>
                    """ + PW_MATCH_HTML + r"""
                    <button class="btn-save" type="submit">Admin erstellen</button>
                </form>
            </main>
            <script>""" + THEME_TOGGLE_JS + PW_LIVE_JS + r"""bindLivePasswordValidation("password", "password_confirm");</script>
        </body>
        </html>
        """,
        error=error,
        username_val=username_val,
    )


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    error = None
    username_val = ""

    if request.method == "POST":
        username_val = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE username = ?", (username_val,)).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("notes.dashboard"))
        error = "Ungültige Zugangsdaten."

    return render_template_string(
        r"""
        <!DOCTYPE html>
        <html lang="de">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>SecretVault - Anmeldung</title>
            <script>if (localStorage.getItem("theme") === "light") document.documentElement.classList.add("light-mode");</script>
            <style>""" + AUTH_THEME_CSS + r"""</style>
        </head>
        <body>
            <main class="auth-card">
                <div class="auth-top">
                    <span class="brand-badge">🔐 SecretVault</span>
                    <button type="button" class="theme-mini-btn" id="auth-theme-btn">🌙 / ☀️</button>
                </div>
                <h1>Anmelden</h1>
                <p class="subtitle">Melde dich mit deinem SecretVault-Konto an.</p>
                {% if error %}<div class="alert-error">{{ error }}</div>{% endif %}
                <form method="post">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <label for="username">Benutzername</label>
                    <input id="username" name="username" value="{{ username_val }}" placeholder="Benutzername" required autofocus>
                    <label for="password">Passwort</label>
                    <input id="password" name="password" type="password" placeholder="Passwort" required>
                    <button class="btn-save" type="submit">Anmelden</button>
                    <div class="auth-extra-actions">
                        <a class="btn-secondary" href="{{ url_for('auth.register') }}">➕ Nutzerkonto erstellen</a>
                        <a class="btn-secondary" href="{{ url_for('auth.forgot_password') }}">🔑 Passwort vergessen</a>
                    </div>
                </form>
            </main>
            <script>""" + THEME_TOGGLE_JS + r"""</script>
        </body>
        </html>
        """,
        error=error,
        username_val=username_val,
    )


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    error = None
    username_val = ""

    if request.method == "POST":
        username_val = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        password_confirm = request.form.get("password_confirm", "")

        if len(username_val) < 3:
            error = "Der Benutzername muss mindestens 3 Zeichen lang sein."
        elif not password_valid(password):
            error = "Bitte erfülle alle Passwort-Mindestanforderungen."
        elif password != password_confirm:
            error = "Die beiden Passwörter stimmen nicht überein."
        else:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'user')",
                    (username_val, generate_password_hash(password)),
                )
                db.commit()
            except sqlite3.IntegrityError:
                error = "Benutzername existiert bereits."
            else:
                return redirect(url_for("auth.login"))

    return render_template_string(
        r"""
        <!DOCTYPE html>
        <html lang="de">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>SecretVault - Nutzerkonto erstellen</title>
            <script>if (localStorage.getItem("theme") === "light") document.documentElement.classList.add("light-mode");</script>
            <style>""" + AUTH_THEME_CSS + r"""</style>
        </head>
        <body>
            <main class="auth-card">
                <div class="auth-top">
                    <span class="brand-badge">🔐 SecretVault • Registrierung</span>
                    <button type="button" class="theme-mini-btn" id="auth-theme-btn">🌙 / ☀️</button>
                </div>
                <h1>Nutzerkonto erstellen</h1>
                <p class="subtitle">Lege ein neues Benutzerkonto für SecretVault an.</p>
                {% if error %}<div class="alert-error">{{ error }}</div>{% endif %}
                <form method="post" autocomplete="off">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <label for="username">Benutzername</label>
                    <input id="username" name="username" value="{{ username_val }}" placeholder="Mindestens 3 Zeichen" required>
                    <label for="password">Passwort</label>
                    <input id="password" name="password" type="password" placeholder="Passwort festlegen" required>
                    """ + PW_CHECKLIST_HTML + r"""
                    <label for="password_confirm">Passwort wiederholen</label>
                    <input id="password_confirm" name="password_confirm" type="password" placeholder="Passwort bestätigen" required>
                    """ + PW_MATCH_HTML + r"""
                    <button class="btn-save" type="submit">Nutzerkonto erstellen</button>
                    <a class="btn-secondary" href="{{ url_for('auth.login') }}">← Zurück zum Login</a>
                </form>
            </main>
            <script>""" + THEME_TOGGLE_JS + PW_LIVE_JS + r"""bindLivePasswordValidation("password", "password_confirm");</script>
        </body>
        </html>
        """,
        error=error,
        username_val=username_val,
    )


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    error = None
    success = None
    username_val = ""

    if request.method == "POST":
        username_val = request.form.get("username", "").strip()
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        db = get_db()
        user = db.execute("SELECT id FROM users WHERE username = ?", (username_val,)).fetchone()

        if not user:
            error = "Kein Benutzerkonto mit diesem Benutzernamen gefunden."
        elif not password_valid(new_password):
            error = "Bitte erfülle alle Passwort-Mindestanforderungen."
        elif new_password != confirm_password:
            error = "Die beiden Passwörter stimmen nicht überein."
        else:
            db.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (generate_password_hash(new_password), user["id"]),
            )
            db.commit()
            success = "Passwort wurde aktualisiert. Du kannst dich jetzt anmelden."

    return render_template_string(
        r"""
        <!DOCTYPE html>
        <html lang="de">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>SecretVault - Passwort vergessen</title>
            <script>if (localStorage.getItem("theme") === "light") document.documentElement.classList.add("light-mode");</script>
            <style>""" + AUTH_THEME_CSS + r"""</style>
        </head>
        <body>
            <main class="auth-card">
                <div class="auth-top">
                    <span class="brand-badge">🔐 SecretVault • Passwort zurücksetzen</span>
                    <button type="button" class="theme-mini-btn" id="auth-theme-btn">🌙 / ☀️</button>
                </div>
                <h1>Passwort vergessen</h1>
                <p class="subtitle">Gib deinen Benutzernamen und ein neues Passwort ein.</p>
                {% if error %}<div class="alert-error">{{ error }}</div>{% endif %}
                {% if success %}<div class="alert-success">{{ success }}</div>{% endif %}
                <form method="post" autocomplete="off">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <label for="username">Benutzername</label>
                    <input id="username" name="username" value="{{ username_val }}" placeholder="Dein Benutzername" required>
                    <label for="new_password">Neues Passwort</label>
                    <input id="new_password" name="new_password" type="password" placeholder="Neues Passwort" required>
                    """ + PW_CHECKLIST_HTML + r"""
                    <label for="confirm_password">Neues Passwort wiederholen</label>
                    <input id="confirm_password" name="confirm_password" type="password" placeholder="Passwort bestätigen" required>
                    """ + PW_MATCH_HTML + r"""
                    <button class="btn-save" type="submit">Passwort speichern</button>
                    <a class="btn-secondary" href="{{ url_for('auth.login') }}">← Zurück zum Login</a>
                </form>
            </main>
            <script>""" + THEME_TOGGLE_JS + PW_LIVE_JS + r"""bindLivePasswordValidation("new_password", "confirm_password");</script>
        </body>
        </html>
        """,
        error=error,
        success=success,
        username_val=username_val,
    )


@auth_bp.route("/logout", methods=["GET", "POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("auth.login"))