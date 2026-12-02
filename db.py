import html
import re
import sqlite3
from html.parser import HTMLParser
from werkzeug.security import generate_password_hash
from config import DB_PATH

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
def get_db_connection():
    return sqlite3.connect(DB_PATH)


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
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  username TEXT,
                  email TEXT,
                  password TEXT,
                  reset_token TEXT)""")
    for col_sql in (
        "ALTER TABLE users ADD COLUMN reset_token_created_at TEXT DEFAULT ''",
        "ALTER TABLE users ADD COLUMN reset_token_expires TEXT DEFAULT ''",
        "ALTER TABLE users ADD COLUMN bg_image TEXT DEFAULT ''",
        "ALTER TABLE users ADD COLUMN bg_blur INTEGER DEFAULT 0",
        "ALTER TABLE users ADD COLUMN first_name TEXT DEFAULT ''",
        "ALTER TABLE users ADD COLUMN last_name TEXT DEFAULT ''",
        "ALTER TABLE users ADD COLUMN avatar TEXT DEFAULT ''",
    ):
        try:
            c.execute(col_sql)
        except sqlite3.OperationalError:
            pass

    c.execute("""CREATE TABLE IF NOT EXISTS folders 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  user_id INTEGER,
                  name TEXT)""")
    for col_sql in (
        "ALTER TABLE folders ADD COLUMN color TEXT DEFAULT '#38bdf8'",
        "ALTER TABLE folders ADD COLUMN icon TEXT DEFAULT ''",
    ):
        try:
            c.execute(col_sql)
        except sqlite3.OperationalError:
            pass

    c.execute("""CREATE TABLE IF NOT EXISTS notes 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  user_id INTEGER,
                  folder_id INTEGER,
                  title TEXT,
                  content TEXT)""")
    for col_sql in (
        "ALTER TABLE notes ADD COLUMN created_by TEXT DEFAULT ''",
        "ALTER TABLE notes ADD COLUMN updated_by TEXT DEFAULT ''",
    ):
        try:
            c.execute(col_sql)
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

