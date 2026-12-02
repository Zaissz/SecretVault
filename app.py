import hmac
import html
import os
import re
import secrets
import sqlite3
import uuid
import hashlib
from datetime import datetime, timedelta
from html.parser import HTMLParser
from flask import Flask, render_template, request, redirect, session, send_file
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # Max. 25 MB pro Datei-Upload
app.secret_key = secrets.token_hex(32)
def get_or_create_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": get_or_create_csrf_token()}


@app.before_request
def validate_csrf_token():
    if request.method != "POST":
        return None

    expected = session.get("csrf_token")
    sent = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token")
        or ""
    )

    if not expected or not sent or not hmac.compare_digest(str(expected), str(sent)):
        return render_template(
            "error_403.html",
            status_label="403 CSRF BLOCKED",
            title="Ungültiges CSRF-Token",
            message="Die Anfrage wurde aus Sicherheitsgründen blockiert (fehlendes oder ungültiges CSRF-Token).",
        ), 403
    return None

# Pfad zum USB-Stick an der FRITZ!Box
NAS_UPLOAD_DIR = r"\\192.168.178.45\FRITZ.NASzaissz\VOLUME\SecretVault_Files"


# --- SCHUTZ GEGEN STORED XSS (HTML-Sanitizer) ---
ALLOWED_TAGS = {
    "p", "br", "b", "strong", "i", "em", "u", "s", "strike",
    "ul", "ol", "li", "h1", "h2", "h3", "div", "span", "font",
}
VOID_TAGS = {"br"}
ALLOWED_ATTRS = {"style", "color", "face", "size"}
ALLOWED_CSS_PROPS = {
    "color", "background-color", "text-align",
    "font-weight", "font-style", "text-decoration",
}


def sanitize_style(style_val):
    safe_parts = []
    for part in style_val.split(";"):
        if ":" in part:
            prop, val = part.split(":", 1)
            prop = prop.strip().lower()
            val = val.strip()
            if (
                prop in ALLOWED_CSS_PROPS
                and "url(" not in val.lower()
                and "expression" not in val.lower()
            ):
                safe_parts.append(f"{prop}: {html.escape(val, quote=True)}")
    return "; ".join(safe_parts)


class HTMLSanitizer(HTMLParser):
    def __init__(self):
        super().__init__()
        self.output = []
        self.skip_depth = 0

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in {"script", "style"}:
            self.skip_depth += 1
            return
        if self.skip_depth > 0 or tag not in ALLOWED_TAGS:
            return

        clean_attrs = []
        for attr, val in attrs:
            attr = attr.lower()
            if attr not in ALLOWED_ATTRS or val is None:
                continue
            if attr == "style":
                clean_style = sanitize_style(val)
                if clean_style:
                    clean_attrs.append(f'style="{clean_style}"')
            else:
                clean_attrs.append(f'{attr}="{html.escape(val, quote=True)}"')

        attr_str = (" " + " ".join(clean_attrs)) if clean_attrs else ""
        self.output.append(f"<{tag}{attr_str}>")

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in {"script", "style"}:
            if self.skip_depth > 0:
                self.skip_depth -= 1
            return
        if self.skip_depth == 0 and tag in ALLOWED_TAGS and tag not in VOID_TAGS:
            self.output.append(f"</{tag}>")

    def handle_data(self, data):
        if self.skip_depth == 0:
            self.output.append(html.escape(data))


def sanitize_html(raw_html):
    if not raw_html:
        return ""
    parser = HTMLSanitizer()
    parser.feed(raw_html)
    return "".join(parser.output)


# --- HILFSFUNKTIONEN & BERECHTIGUNGEN ---
def is_valid_password(password):
    """Prüft: mind. 12 Zeichen, 1 Großbuchstabe, 1 Zahl, 1 Sonderzeichen."""
    if len(password) < 12:
        return False
    if not re.search(r"[A-Z]", password):
        return False
    if not re.search(r"[0-9]", password):
        return False
    if not re.search(r"[^A-Za-z0-9\s]", password):
        return False
    return True


def format_file_size(size_bytes):
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes / (1024 * 1024):.1f} MB"


def get_folder_access(cursor, folder_id, user_id):
    """Gibt 'owner', 'edit', 'read' oder None für einen Ordner zurück."""
    cursor.execute("SELECT user_id FROM folders WHERE id = ?", (folder_id,))
    folder_row = cursor.fetchone()
    if not folder_row:
        return None
    if folder_row[0] == user_id:
        return "owner"

    cursor.execute(
        "SELECT permission FROM folder_shares WHERE folder_id = ? AND shared_with_user_id = ?",
        (folder_id, user_id),
    )
    share_row = cursor.fetchone()
    if share_row and share_row[0] in ("read", "edit"):
        return share_row[0]
    return None


def get_note_access(cursor, note_id, user_id):
    """Gibt 'owner', 'edit', 'read' oder None für eine Notiz zurück."""
    cursor.execute("SELECT user_id, folder_id FROM notes WHERE id = ?", (note_id,))
    row = cursor.fetchone()
    if not row:
        return None

    note_owner_id, folder_id = row
    if note_owner_id == user_id:
        return "owner"

    if folder_id:
        folder_access = get_folder_access(cursor, folder_id, user_id)
        if folder_access == "owner":
            return "edit"
        return folder_access

    return None


def get_file_access(cursor, file_id, user_id):
    """Gibt 'owner', 'edit', 'read' oder None für eine Datei zurück."""
    cursor.execute("SELECT user_id, folder_id, note_id FROM folder_files WHERE id = ?", (file_id,))
    row = cursor.fetchone()
    if not row:
        return None

    file_owner_id, folder_id, note_id = row
    if note_id:
        return get_note_access(cursor, note_id, user_id)
    if folder_id:
        return get_folder_access(cursor, folder_id, user_id)
    if file_owner_id == user_id:
        return "owner"
    return None


def init_db():

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  username TEXT,
                  email TEXT,
                  password TEXT,
                  reset_token TEXT)""")
    try:
        c.execute("ALTER TABLE users ADD COLUMN reset_token_created_at TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE users ADD COLUMN reset_token_expires TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE users ADD COLUMN bg_image TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE users ADD COLUMN bg_blur INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass

    c.execute("""CREATE TABLE IF NOT EXISTS folders 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  user_id INTEGER,
                  name TEXT)""")
    try:
        c.execute("ALTER TABLE folders ADD COLUMN color TEXT DEFAULT '#38bdf8'")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE folders ADD COLUMN icon TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass

    c.execute("""CREATE TABLE IF NOT EXISTS notes 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  user_id INTEGER,
                  folder_id INTEGER,
                  title TEXT,
                  content TEXT)""")
    try:
        c.execute("ALTER TABLE notes ADD COLUMN created_by TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE notes ADD COLUMN updated_by TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass

    c.execute("""CREATE TABLE IF NOT EXISTS folder_shares 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  folder_id INTEGER,
                  shared_with_user_id INTEGER,
                  permission TEXT)""")

    c.execute("""CREATE TABLE IF NOT EXISTS note_history 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  note_id INTEGER,
                  username TEXT,
                  action TEXT,
                  content TEXT,
                  created_at TEXT)""")

    c.execute("""CREATE TABLE IF NOT EXISTS folder_files 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  folder_id INTEGER,
                  user_id INTEGER,
                  note_id INTEGER,
                  original_name TEXT,
                  stored_name TEXT,
                  file_size INTEGER,
                  uploaded_by TEXT,
                  uploaded_at TEXT)""")
    try:
        c.execute("ALTER TABLE folder_files ADD COLUMN note_id INTEGER")
    except sqlite3.OperationalError:
        pass

    c.execute("SELECT COUNT(*) FROM users")
    if c.fetchone()[0] == 0:
        c.execute(
            "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
            ("admin", "admin@vault.local", generate_password_hash("SuperGeheim99!")),
        )
        c.execute(
            "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
            ("gast", "gast@vault.local", generate_password_hash("GastPasswort99!")),
        )
        c.execute(
            "INSERT INTO notes (user_id, folder_id, title, content, created_by, updated_by) VALUES (1, NULL, 'Top Secret', 'FLAG{admin_geheimnis_123}', 'admin', 'admin')"
        )
        c.execute(
            "INSERT INTO notes (user_id, folder_id, title, content, created_by, updated_by) VALUES (2, NULL, 'Willkommen', 'Das ist deine erste eigene Notiz.', 'gast', 'gast')"
        )
        conn.commit()
    conn.close()


init_db()


@app.errorhandler(413)
def file_too_large(_error):    
    return render_template(
        "error_403.html",
        status_label="413 PAYLOAD TOO LARGE",
        title="Datei zu groß",
        message="Die ausgewählte Datei überschreitet das Upload-Limit von 25 MB.",
    ), 413


@app.route("/")
def index():
    if "user_id" in session:
        return redirect("/dashboard")
    return redirect("/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]

        conn = sqlite3.connect("database.db")
        c = conn.cursor()
        c.execute("SELECT id, username, email, password FROM users WHERE username = ?", (username,))
        user = c.fetchone()

        valid = False
        if user:
            stored_pw = user[3]
            if stored_pw.startswith(("scrypt:", "pbkdf2:")):
                valid = check_password_hash(stored_pw, password)
            else:
                valid = (stored_pw == password)
                if valid:
                    c.execute(
                        "UPDATE users SET password = ? WHERE id = ?",
                        (generate_password_hash(password), user[0]),
                    )
                    conn.commit()

        conn.close()

        if valid:
            session["user_id"] = user[0]
            session["username"] = user[1]
            return render_template("login_success.html", username=user[1])
        else:
            error = "Falscher Benutzername oder falsches Passwort!"

    return render_template("login.html", error=error)


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip()
        password = request.form["password"]

        if not is_valid_password(password):
            error = "Passwort zu schwach! Mind. 12 Zeichen, 1 Großbuchstabe, 1 Zahl und 1 Sonderzeichen."
        else:
            conn = sqlite3.connect("database.db")
            c = conn.cursor()
            c.execute("SELECT id FROM users WHERE username = ? OR email = ?", (username, email))
            if c.fetchone():
                error = "Benutzername oder E-Mail ist bereits vergeben!"
            else:
                hashed_pw = generate_password_hash(password)
                c.execute(
                    "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                    (username, email, hashed_pw),
                )
                user_id = c.lastrowid
                conn.commit()
                conn.close()

                session["user_id"] = user_id
                session["username"] = username
                return render_template("register_success.html", username=username)
            conn.close()

    return render_template("register.html", error=error)


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    message = None
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip()
        conn = sqlite3.connect("database.db")
        c = conn.cursor()
        c.execute(
            "SELECT id FROM users WHERE username = ? AND email = ?",
            (username, email),
        )
        user = c.fetchone()

        if user:
            raw_token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
            created_at = datetime.utcnow().isoformat()
            c.execute(
                "UPDATE users SET reset_token = ?, reset_token_created_at = ? WHERE id = ?",
                (token_hash, created_at, user[0]),
            )
            conn.commit()
            print(f"\n[SIMULIERTE E-MAIL] Reset-Link für {username} ({email}) [gültig 5 Min.]:")
            print(f"http://127.0.0.1:5000/reset-password/{raw_token}\n")

        conn.close()
        message = "Falls Benutzername und E-Mail zusammenpassen, wurde ein Reset-Link generiert (schau ins Terminal)."

    return render_template("forgot_password.html", message=message)



@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute(
        "SELECT id, reset_token_created_at FROM users WHERE reset_token = ?",
        (token_hash,),
    )
    user = c.fetchone()

    if not user:
        conn.close()
        return "Ungültiger oder bereits verwendeter Reset-Link. <a href='/login'>Zum Login</a>"

    user_id, created_raw = user
    is_expired = True
    if created_raw:
        try:
            created_dt = datetime.fromisoformat(created_raw)
            is_expired = datetime.utcnow() > (created_dt + timedelta(minutes=5))
        except ValueError:
            is_expired = True

    if is_expired:
        c.execute(
            "UPDATE users SET reset_token = NULL, reset_token_created_at = NULL WHERE id = ?",
            (user_id,),
        )
        conn.commit()
        conn.close()
        return "Der Reset-Link ist abgelaufen (5 Min.). <a href='/forgot-password'>Neuen Link anfordern</a>"

    error = None
    if request.method == "POST":
        new_password = request.form["password"]
        if not is_valid_password(new_password):
            error = "Passwort zu schwach! Mind. 12 Zeichen, 1 Großbuchstabe, 1 Zahl und 1 Sonderzeichen."
        else:
            hashed_pw = generate_password_hash(new_password)
            c.execute(
                """UPDATE users
                   SET password = ?, reset_token = NULL, reset_token_created_at = NULL
                   WHERE id = ? AND reset_token = ?""",
                (hashed_pw, user_id, token_hash),
            )
            conn.commit()
            conn.close()
            return redirect("/login")

    conn.close()
    return render_template("reset_password.html", error=error, token=token)

@app.route("/create-folder", methods=["POST"])
def create_folder():
    if "user_id" not in session:
        return redirect("/login")

    name = request.form["name"].strip()
    if name:
        conn = sqlite3.connect("database.db")
        c = conn.cursor()
        c.execute(
            "INSERT INTO folders (user_id, name) VALUES (?, ?)",
            (session["user_id"], name),
        )
        conn.commit()
        conn.close()

    return redirect("/dashboard")


@app.route("/folder-style/<int:folder_id>", methods=["POST"])
def update_folder_style(folder_id):
    if "user_id" not in session:
        return "", 401

    data = request.get_json() or {}
    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    if "color" in data:
        c.execute(
            "UPDATE folders SET color = ? WHERE id = ? AND user_id = ?",
            (data["color"], folder_id, session["user_id"]),
        )
    if "icon" in data:
        c.execute(
            "UPDATE folders SET icon = ? WHERE id = ? AND user_id = ?",
            (data["icon"], folder_id, session["user_id"]),
        )

    conn.commit()
    conn.close()
    return "", 204


@app.route("/share-folder/<int:folder_id>", methods=["POST"])
def share_folder(folder_id):
    if "user_id" not in session:
        return redirect("/login")

    target_username = request.form["username"].strip()
    permission = request.form.get("permission", "read")
    if permission not in ("read", "edit"):
        permission = "read"

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("SELECT id FROM folders WHERE id = ? AND user_id = ?", (folder_id, session["user_id"]))
    if not c.fetchone():
        conn.close()
        return render_template(
            "error_403.html",
            message="Sie haben keine Berechtigung, um diesen Ordner zu teilen.",
        ), 403

    c.execute("SELECT id FROM users WHERE username = ?", (target_username,))
    target = c.fetchone()
    if target and target[0] != session["user_id"]:
        c.execute(
            "SELECT id FROM folder_shares WHERE folder_id = ? AND shared_with_user_id = ?",
            (folder_id, target[0]),
        )
        existing = c.fetchone()
        if existing:
            c.execute("UPDATE folder_shares SET permission = ? WHERE id = ?", (permission, existing[0]))
        else:
            c.execute(
                "INSERT INTO folder_shares (folder_id, shared_with_user_id, permission) VALUES (?, ?, ?)",
                (folder_id, target[0], permission),
            )
        conn.commit()

    conn.close()
    return redirect(f"/dashboard?folder={folder_id}")


@app.route("/unshare-folder/<int:folder_id>/<int:target_user_id>", methods=["POST"])
def unshare_folder(folder_id, target_user_id):
    if "user_id" not in session:
        return redirect("/login")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("SELECT id FROM folders WHERE id = ? AND user_id = ?", (folder_id, session["user_id"]))
    if not c.fetchone():
        conn.close()
        return render_template(
            "error_403.html",
            message="Sie haben keine Berechtigung, um Freigaben dieses Ordners zu verwalten.",
        ), 403

    c.execute(
        "DELETE FROM folder_shares WHERE folder_id = ? AND shared_with_user_id = ?",
        (folder_id, target_user_id),
    )
    conn.commit()
    conn.close()
    return redirect(f"/dashboard?folder={folder_id}")


# --- DATEI-UPLOAD & DOWNLOAD ÜBER FRITZ!BOX USB-STICK ---
@app.route("/upload-file", methods=["POST"])
def upload_file():
    if "user_id" not in session:
        return redirect("/login")

    folder_id = request.form.get("folder_id", type=int) or None
    note_id = request.form.get("note_id", type=int) or None
    return_to = request.form.get("return_to", "")
    uploaded = request.files.get("file")

    if not uploaded or not uploaded.filename:
        if return_to == "note" and note_id:
            return redirect(f"/note/{note_id}")
        return redirect(f"/dashboard?folder={folder_id}" if folder_id else "/dashboard")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    # Wenn einer Notiz zugewiesen: Notiz-Berechtigung prüfen und Ordner-ID der Notiz übernehmen
    if note_id:
        note_access = get_note_access(c, note_id, session["user_id"])
        if note_access not in ("owner", "edit"):
            conn.close()
            return render_template(
                "error_403.html",
                message="Sie haben keine Berechtigung, um Dateien an diese Notiz anzuhängen.",
            ), 403
        c.execute("SELECT folder_id FROM notes WHERE id = ?", (note_id,))
        note_row = c.fetchone()
        folder_id = note_row[0] if note_row else None
    elif folder_id:
        access = get_folder_access(c, folder_id, session["user_id"])
        if access not in ("owner", "edit"):
            conn.close()
            return render_template(
                "error_403.html",
                message="Sie haben keine Berechtigung, um Dateien in diesen Ordner hochzuladen.",
            ), 403

    clean_original_name = os.path.basename(uploaded.filename).replace("\x00", "").strip() or "datei"
    stored_name = f"{uuid.uuid4().hex}.bin"

    uploaded.seek(0, os.SEEK_END)
    file_size = uploaded.tell()
    uploaded.seek(0)

    try:
        os.makedirs(NAS_UPLOAD_DIR, exist_ok=True)
        target_path = os.path.join(NAS_UPLOAD_DIR, stored_name)
        uploaded.save(target_path)
    except OSError:
        conn.close()
        return render_template(
            "error_403.html",
            status_label="503 NAS OFFLINE",
            title="FRITZ!Box-USB-Stick nicht erreichbar",
            message="Die Datei konnte nicht auf dem USB-Stick gespeichert werden. Prüfe die Verbindung zu FRITZ.NAS.",
        ), 503

    now = datetime.now().strftime("%d.%m.%Y %H:%M")
    c.execute(
        """INSERT INTO folder_files
           (folder_id, user_id, note_id, original_name, stored_name, file_size, uploaded_by, uploaded_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (folder_id, session["user_id"], note_id, clean_original_name, stored_name, file_size, session["username"], now),
    )
    conn.commit()
    conn.close()

    if return_to == "note" and note_id:
        return redirect(f"/note/{note_id}")
    if folder_id:
        return redirect(f"/dashboard?folder={folder_id}")
    return redirect("/dashboard")


@app.route("/download-file/<int:file_id>")
def download_file(file_id):
    if "user_id" not in session:
        return redirect("/login")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    access = get_file_access(c, file_id, session["user_id"])
    if not access:
        conn.close()
        return render_template(
            "error_403.html",
            message="Sie haben keine Berechtigung, um diese Datei herunterzuladen.",
        ), 403

    c.execute("SELECT original_name, stored_name FROM folder_files WHERE id = ?", (file_id,))
    row = c.fetchone()
    conn.close()

    if not row:
        return render_template(
            "error_403.html",
            status_label="404 NOT FOUND",
            title="Datei nicht gefunden",
            message="Dieser Dateieintrag existiert nicht mehr.",
        ), 404

    original_name, stored_name = row
    file_path = os.path.join(NAS_UPLOAD_DIR, stored_name)

    if not os.path.isfile(file_path):
        return render_template(
            "error_403.html",
            status_label="404 NOT FOUND",
            title="Datei auf USB-Stick fehlt",
            message="Die Datei wurde auf dem FRITZ!Box-USB-Stick nicht gefunden oder der Stick ist getrennt.",
        ), 404

    return send_file(file_path, as_attachment=True, download_name=original_name)


@app.route("/delete-file/<int:file_id>", methods=["POST"])
def delete_file(file_id):
    if "user_id" not in session:
        return redirect("/login")

    folder_id = request.form.get("folder_id", type=int)
    note_id = request.form.get("note_id", type=int)
    return_to = request.form.get("return_to", "")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    access = get_file_access(c, file_id, session["user_id"])
    if access not in ("owner", "edit"):
        conn.close()
        return render_template(
            "error_403.html",
            message="Sie haben keine Berechtigung, um diese Datei zu löschen.",
        ), 403

    c.execute("SELECT stored_name FROM folder_files WHERE id = ?", (file_id,))
    row = c.fetchone()
    if row:
        file_path = os.path.join(NAS_UPLOAD_DIR, row[0])
        try:
            if os.path.isfile(file_path):
                os.remove(file_path)
        except OSError:
            pass

    c.execute("DELETE FROM folder_files WHERE id = ?", (file_id,))
    conn.commit()
    conn.close()

    if return_to == "note" and note_id:
        return redirect(f"/note/{note_id}")
    if folder_id:
        return redirect(f"/dashboard?folder={folder_id}")
    return redirect("/dashboard")


@app.route("/dashboard", methods=["GET", "POST"])
def dashboard():
    if "user_id" not in session:
        return redirect("/login")

    active_folder = request.args.get("folder", type=int)
    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    if request.method == "POST":
        title = request.form["title"].strip()
        content = sanitize_html(request.form["content"])
        folder_id = request.form.get("folder_id", type=int) or None

        if folder_id:
            access = get_folder_access(c, folder_id, session["user_id"])
            if access not in ("owner", "edit"):
                conn.close()
                return render_template(
                    "error_403.html",
                    message="Sie haben keine Schreibberechtigung für diesen Ordner.",
                ), 403

        now = datetime.now().strftime("%d.%m.%Y %H:%M")
        c.execute(
            "INSERT INTO notes (user_id, folder_id, title, content, created_by, updated_by) VALUES (?, ?, ?, ?, ?, ?)",
            (session["user_id"], folder_id, title, content, session["username"], session["username"]),
        )
        note_id = c.lastrowid
        c.execute(
            "INSERT INTO note_history (note_id, username, action, content, created_at) VALUES (?, ?, ?, ?, ?)",
            (note_id, session["username"], "Erstellt", content, now),
        )
        conn.commit()

        conn.close()
        if folder_id:
            return redirect(f"/dashboard?folder={folder_id}")
        return redirect("/dashboard")

    c.execute("SELECT id, name, color, icon FROM folders WHERE user_id = ?", (session["user_id"],))
    folders = c.fetchall()

    c.execute(
        """SELECT f.id, f.name, f.color, f.icon, fs.permission, u.username
           FROM folder_shares fs
           JOIN folders f ON fs.folder_id = f.id
           JOIN users u ON f.user_id = u.id
           WHERE fs.shared_with_user_id = ?""",
        (session["user_id"],),
    )
    shared_folders = c.fetchall()

    active_folder_name = None
    active_folder_color = "#38bdf8"
    active_folder_icon = ""
    is_folder_owner = False
    can_edit_folder = True
    folder_owner_name = ""
    folder_shares_list = []

    if active_folder:
        for f in folders:
            if f[0] == active_folder:
                active_folder_name = f[1]
                active_folder_color = f[2] or "#38bdf8"
                active_folder_icon = f[3] or ""
                is_folder_owner = True
                can_edit_folder = True
                break

        if not is_folder_owner:
            for sf in shared_folders:
                if sf[0] == active_folder:
                    active_folder_name = sf[1]
                    active_folder_color = sf[2] or "#38bdf8"
                    active_folder_icon = sf[3] or ""
                    can_edit_folder = sf[4] == "edit"
                    break

        if active_folder_name is None:

            conn.close()
            return render_template(
                "error_403.html",
                message="Sie haben keine Berechtigung, um diesen Ordner zu öffnen.",
            ), 403

        c.execute(
            "SELECT u.username FROM folders f JOIN users u ON f.user_id = u.id WHERE f.id = ?",
            (active_folder,),
        )
        owner_row = c.fetchone()
        folder_owner_name = owner_row[0] if owner_row else ""

        c.execute(
            """SELECT u.id, u.username, fs.permission
               FROM folder_shares fs
               JOIN users u ON fs.shared_with_user_id = u.id
               WHERE fs.folder_id = ?""",
            (active_folder,),
        )
        folder_shares_list = c.fetchall()

    if active_folder:
        c.execute(
            "SELECT id, title, content, created_by, updated_by FROM notes WHERE folder_id = ?",
            (active_folder,),
        )
        raw_notes = c.fetchall()
        c.execute(
            "SELECT id, original_name, file_size, uploaded_by, uploaded_at FROM folder_files WHERE folder_id = ? AND note_id IS NULL ORDER BY id DESC",
            (active_folder,),
        )
        raw_files = c.fetchall()
    else:
        c.execute(
    "SELECT id, title, content, created_by, updated_by FROM notes WHERE user_id = ?",
    (session["user_id"],),
        )
        raw_notes = c.fetchall()
        c.execute(
            "SELECT id, original_name, file_size, uploaded_by, uploaded_at FROM folder_files WHERE user_id = ? AND folder_id IS NULL AND note_id IS NULL ORDER BY id DESC",
            (session["user_id"],),
        )
        raw_files = c.fetchall()

    # Angehängte Dateien pro Notiz laden
    note_files_map = {}
    note_ids = [n[0] for n in raw_notes]
    if note_ids:
        placeholders = ",".join("?" for _ in note_ids)
        c.execute(
            f"""SELECT id, note_id, original_name, file_size, uploaded_by, uploaded_at
                FROM folder_files
                WHERE note_id IN ({placeholders})
                ORDER BY id DESC""",
            note_ids,
        )
        for row in c.fetchall():
            note_files_map.setdefault(row[1], []).append(
                (row[0], row[2], format_file_size(row[3]), row[4], row[5])
            )
            c.execute("SELECT bg_image, bg_blur FROM users WHERE id = ?", (session["user_id"],))
    bg_row = c.fetchone()
    bg_image = (bg_row[0] or "") if bg_row else ""
    bg_blur = (bg_row[1] or 0) if bg_row else 0
    try:
        c.execute("ALTER TABLE users ADD COLUMN first_name TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE users ADD COLUMN last_name TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE users ADD COLUMN avatar TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE users ADD COLUMN first_name TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE users ADD COLUMN last_name TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE users ADD COLUMN avatar TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    c.execute(
        "SELECT first_name, last_name, email, avatar, bg_image, bg_blur FROM users WHERE id = ?",
        (session["user_id"],),
    )
    u_row = c.fetchone()
    first_name = (u_row[0] or "") if u_row else ""
    last_name = (u_row[1] or "") if u_row else ""
    email = (u_row[2] or "") if u_row else ""
    avatar = (u_row[3] or "") if u_row else ""
    bg_image = (u_row[4] or "") if u_row else ""
    bg_blur = (u_row[5] or 0) if u_row else 0
    conn.close()

    notes = [
        (n[0], n[1], sanitize_html(n[2]), n[3], n[4])
        for n in raw_notes
    ]
    files = [
        (f[0], f[1], format_file_size(f[2]), f[3], f[4])
        for f in raw_files
    ]

    return render_template(
        "dashboard.html",
        username=session["username"],
        notes=notes,
        note_files_map=note_files_map,
        files=files,
        folders=folders,
        shared_folders=shared_folders,
        active_folder=active_folder,
        active_folder_name=active_folder_name,
        active_folder_color=active_folder_color,
        active_folder_icon=active_folder_icon,
        is_folder_owner=is_folder_owner,
        can_edit_folder=can_edit_folder,
        folder_owner_name=folder_owner_name,
        folder_shares_list=folder_shares_list,
        bg_image=bg_image,
        bg_blur=bg_blur,
        first_name=first_name,
        last_name=last_name,
        email=email,
        avatar=avatar,
    )


@app.route("/note/<int:note_id>", methods=["GET", "POST"])
def view_note(note_id):
    if "user_id" not in session:
        return redirect("/login")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute(
        "SELECT username, first_name, last_name, email, avatar, bg_image, bg_blur FROM users WHERE id = ?",
        (session["user_id"],),
    )
    u_row = c.fetchone()
    current_username = (u_row[0] or session.get("username", "")) if u_row else session.get("username", "")
    first_name = (u_row[1] or "") if u_row else ""
    last_name = (u_row[2] or "") if u_row else ""
    email = (u_row[3] or "") if u_row else ""
    avatar = (u_row[4] or "") if u_row else ""
    bg_image = (u_row[5] or "") if u_row else ""
    bg_blur = (u_row[6] or 0) if u_row else 0
    access = get_note_access(c, note_id, session["user_id"])

    if not access:
        conn.close()
        return render_template(
            "error_403.html",
            message="Sie haben keine Berechtigung, um diese Notiz zu öffnen.",
        ), 403

    can_edit = access in ("owner", "edit")
    saved = False

    if request.method == "POST":
        if not can_edit:
            conn.close()
            return render_template(
                "error_403.html",
                message="Sie haben keine Berechtigung, um diese Notiz zu bearbeiten.",
            ), 403

        title = request.form["title"].strip()
        content = sanitize_html(request.form["content"])
        now = datetime.now().strftime("%d.%m.%Y %H:%M")

        c.execute(
            "UPDATE notes SET title = ?, content = ?, updated_by = ? WHERE id = ?",
            (title, content, session["username"], note_id),
        )
        c.execute(
            "INSERT INTO note_history (note_id, username, action, content, created_at) VALUES (?, ?, ?, ?, ?)",
            (note_id, session["username"], "Bearbeitet", content, now),
        )
        conn.commit()
        saved = True

    c.execute(
        "SELECT id, title, content, user_id, folder_id, created_by, updated_by FROM notes WHERE id = ?",
        (note_id,),
    )
    raw_note = c.fetchone()
    note = (
        raw_note[0],
        raw_note[1],
        sanitize_html(raw_note[2]),
        raw_note[3],
        raw_note[4],
        raw_note[5],
        raw_note[6],
    )

    c.execute(
        "SELECT id, original_name, file_size, uploaded_by, uploaded_at FROM folder_files WHERE note_id = ? ORDER BY id DESC",
        (note_id,),
    )
    note_files = [
        (f[0], f[1], format_file_size(f[2]), f[3], f[4])
        for f in c.fetchall()
    ]

    c.execute(
        "SELECT username, action, content, created_at FROM note_history WHERE note_id = ? ORDER BY id DESC",
        (note_id,),
    )
    raw_history = c.fetchall()
    history = [
        (h[0], h[1], sanitize_html(h[2]), h[3])
        for h in raw_history
    ]
    conn.close()

    return render_template(
        "note_editor.html",
        note=note,
        note_files=note_files,
        saved=saved,
        can_edit=can_edit,
        history=history,
        username=current_username,
        first_name=first_name,
        last_name=last_name,
        email=email,
        avatar=avatar,
        bg_image=bg_image,
        bg_blur=bg_blur,
    )


@app.route("/delete-note/<int:note_id>", methods=["POST"])
def delete_note(note_id):
    if "user_id" not in session:
        return redirect("/login")

    folder_id = request.form.get("folder_id")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    access = get_note_access(c, note_id, session["user_id"])
    if access not in ("owner", "edit"):
        conn.close()
        return render_template(
            "error_403.html",
            message="Sie haben keine Berechtigung, um diese Notiz zu löschen.",
        ), 403

    # Verknüpfte Dateien auf dem USB-Stick ebenfalls bereinigen
    c.execute("SELECT stored_name FROM folder_files WHERE note_id = ?", (note_id,))
    for (stored_name,) in c.fetchall():
        file_path = os.path.join(NAS_UPLOAD_DIR, stored_name)
        try:
            if os.path.isfile(file_path):
                os.remove(file_path)
        except OSError:
            pass

    c.execute("DELETE FROM folder_files WHERE note_id = ?", (note_id,))
    c.execute("DELETE FROM note_history WHERE note_id = ?", (note_id,))
    c.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    conn.commit()
    conn.close()

    if folder_id:
        return redirect(f"/dashboard?folder={folder_id}")
    return redirect("/dashboard")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

@app.route("/delete-folder/<int:folder_id>", methods=["POST"])
def delete_folder(folder_id):
    if "user_id" not in session:
        return redirect("/login")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("SELECT id FROM folders WHERE id = ? AND user_id = ?", (folder_id, session["user_id"]))
    if not c.fetchone():
        conn.close()
        return render_template(
            "error_403.html",
            message="Sie haben keine Berechtigung, um diesen Ordner zu löschen.",
        ), 403

    c.execute("UPDATE notes SET folder_id = NULL WHERE folder_id = ? AND user_id = ?", (folder_id, session["user_id"]))
    c.execute("DELETE FROM folder_shares WHERE folder_id = ?", (folder_id,))
    c.execute("DELETE FROM folders WHERE id = ? AND user_id = ?", (folder_id, session["user_id"]))
    conn.commit()
    conn.close()

    return redirect("/dashboard")
ALLOWED_BG_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
LOCAL_BG_DIR = os.path.join(app.instance_path, "backgrounds")


def _remove_bg_file(filename):
    if not filename:
        return
    for base_dir in (NAS_UPLOAD_DIR, LOCAL_BG_DIR):
        candidate = os.path.join(base_dir, filename)
        try:
            if os.path.isfile(candidate):
                os.remove(candidate)
        except OSError:
            pass


@app.route("/update-background", methods=["POST"])
def update_background():
    if "user_id" not in session:
        return redirect("/login")

    try:
        blur_val = int(request.form.get("bg_blur", 0))
    except (TypeError, ValueError):
        blur_val = 0
    blur_val = max(0, min(100, blur_val))

    remove_bg = request.form.get("remove_bg") == "1"
    uploaded = request.files.get("bg_file")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("SELECT bg_image FROM users WHERE id = ?", (session["user_id"],))
    row = c.fetchone()
    current_bg = (row[0] or "") if row else ""
    new_bg = current_bg

    if remove_bg:
        _remove_bg_file(current_bg)
        new_bg = ""
    elif uploaded and uploaded.filename:
        ext = os.path.splitext(uploaded.filename)[1].lower()
        if ext in ALLOWED_BG_EXTS:
            stored_name = f"bg_{uuid.uuid4().hex}{ext}"
            saved_ok = False
            try:
                os.makedirs(NAS_UPLOAD_DIR, exist_ok=True)
                uploaded.save(os.path.join(NAS_UPLOAD_DIR, stored_name))
                saved_ok = True
            except OSError:
                uploaded.seek(0)
                try:
                    os.makedirs(LOCAL_BG_DIR, exist_ok=True)
                    uploaded.save(os.path.join(LOCAL_BG_DIR, stored_name))
                    saved_ok = True
                except OSError:
                    saved_ok = False

            if saved_ok:
                if current_bg:
                    _remove_bg_file(current_bg)
                new_bg = stored_name
            else:
                conn.close()
                return render_template(
                    "error_403.html",
                    status_label="503 STORAGE ERROR",
                    title="Hintergrundbild konnte nicht gespeichert werden",
                    message="Weder auf dem FRITZ!Box-USB-Stick noch lokal konnte die Datei abgelegt werden.",
                ), 503

    c.execute(
        "UPDATE users SET bg_image = ?, bg_blur = ? WHERE id = ?",
        (new_bg, blur_val, session["user_id"]),
    )
    conn.commit()
    conn.close()
    return redirect("/dashboard")


@app.route("/bg-image/<filename>")
def serve_bg_image(filename):
    if "user_id" not in session:
        return redirect("/login")
    if "/" in filename or "\\" in filename or ".." in filename:
        return "", 403

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("SELECT bg_image FROM users WHERE id = ?", (session["user_id"],))
    row = c.fetchone()
    conn.close()

    if not row or not row[0] or row[0] != filename:
        return "", 403

    nas_path = os.path.join(NAS_UPLOAD_DIR, filename)
    local_path = os.path.join(LOCAL_BG_DIR, filename)

    try:
        if os.path.isfile(nas_path):
            return send_file(nas_path)
    except OSError:
        pass

    if os.path.isfile(local_path):
        return send_file(local_path)

    return "", 404
ALLOWED_IMG_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
LOCAL_MEDIA_DIR = os.path.join(app.instance_path, "media")


def _remove_media_file(filename):
    if not filename:
        return
    for base_dir in (NAS_UPLOAD_DIR, LOCAL_MEDIA_DIR):
        candidate = os.path.join(base_dir, filename)
        try:
            if os.path.isfile(candidate):
                os.remove(candidate)
        except OSError:
            pass


def _save_media_file(uploaded, prefix):
    ext = os.path.splitext(uploaded.filename)[1].lower()
    if ext not in ALLOWED_IMG_EXTS:
        return None
    stored_name = f"{prefix}_{uuid.uuid4().hex}{ext}"
    try:
        os.makedirs(NAS_UPLOAD_DIR, exist_ok=True)
        uploaded.save(os.path.join(NAS_UPLOAD_DIR, stored_name))
        return stored_name
    except OSError:
        uploaded.seek(0)
        try:
            os.makedirs(LOCAL_MEDIA_DIR, exist_ok=True)
            uploaded.save(os.path.join(LOCAL_MEDIA_DIR, stored_name))
            return stored_name
        except OSError:
            return None


def _send_media_file(filename):
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        return "", 403
    nas_path = os.path.join(NAS_UPLOAD_DIR, filename)
    local_path = os.path.join(LOCAL_MEDIA_DIR, filename)
    try:
        if os.path.isfile(nas_path):
            return send_file(nas_path)
    except OSError:
        pass
    if os.path.isfile(local_path):
        return send_file(local_path)
    return "", 404


@app.route("/update-profile", methods=["POST"])
def update_profile():
    if "user_id" not in session:
        return redirect("/login")

    first_name = request.form.get("first_name", "").strip()
    last_name = request.form.get("last_name", "").strip()
    email = request.form.get("email", "").strip()

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute(
        "UPDATE users SET first_name = ?, last_name = ?, email = ? WHERE id = ?",
        (first_name, last_name, email, session["user_id"]),
    )
    conn.commit()
    conn.close()
    return redirect("/dashboard")


@app.route("/update-avatar", methods=["POST"])
def update_avatar():
    if "user_id" not in session:
        return redirect("/login")

    uploaded = request.files.get("avatar_file")
    if uploaded and uploaded.filename:
        conn = sqlite3.connect("database.db")
        c = conn.cursor()
        c.execute("SELECT avatar FROM users WHERE id = ?", (session["user_id"],))
        row = c.fetchone()
        old_avatar = (row[0] or "") if row else ""

        stored_name = _save_media_file(uploaded, "avatar")
        if stored_name:
            if old_avatar:
                _remove_media_file(old_avatar)
            c.execute("UPDATE users SET avatar = ? WHERE id = ?", (stored_name, session["user_id"]))
            conn.commit()
        conn.close()

    return redirect("/dashboard")


@app.route("/avatar/<filename>")
def serve_avatar(filename):
    if "user_id" not in session:
        return redirect("/login")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("SELECT avatar FROM users WHERE id = ?", (session["user_id"],))
    row = c.fetchone()
    conn.close()

    if not row or not row[0] or row[0] != filename:
        return "", 403
    return _send_media_file(filename)
if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=False)

