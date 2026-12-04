import html
import re
import sqlite3
import time
from collections import defaultdict
from functools import wraps
from html.parser import HTMLParser
from pathlib import Path

from flask import g, redirect, session, url_for

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "vault.db"
UPLOAD_ROOT = BASE_DIR / "uploads"
AVATAR_DIR = UPLOAD_ROOT / "avatars"
BG_DIR = UPLOAD_ROOT / "backgrounds"
FILES_DIR = UPLOAD_ROOT / "files"

ALLOWED_AVATAR_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
ALLOWED_BG_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
MAX_FILE_BYTES = 25 * 1024 * 1024

# --- HTML-Sanitizer fuer Notizen (Schutz gegen Stored XSS) ---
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


def _sanitize_style(style_val):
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


class _HTMLSanitizer(HTMLParser):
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
                clean_style = _sanitize_style(val)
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
    parser = _HTMLSanitizer()
    parser.feed(raw_html)
    parser.close()
    return "".join(parser.output)


# --- Datenbank ---
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    try:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                avatar TEXT,
                first_name TEXT DEFAULT '',
                last_name TEXT DEFAULT '',
                email TEXT DEFAULT '',
                bg_image TEXT,
                bg_blur INTEGER DEFAULT 0
            )
            """
        )
        user_cols = [r[1] for r in db.execute("PRAGMA table_info(users)").fetchall()]
        for col, ddl in [
            ("avatar", "ALTER TABLE users ADD COLUMN avatar TEXT"),
            ("first_name", "ALTER TABLE users ADD COLUMN first_name TEXT DEFAULT ''"),
            ("last_name", "ALTER TABLE users ADD COLUMN last_name TEXT DEFAULT ''"),
            ("email", "ALTER TABLE users ADD COLUMN email TEXT DEFAULT ''"),
            ("bg_image", "ALTER TABLE users ADD COLUMN bg_image TEXT"),
            ("bg_blur", "ALTER TABLE users ADD COLUMN bg_blur INTEGER DEFAULT 0"),
        ]:
            if col not in user_cols:
                db.execute(ddl)

        db.execute(
            """
            CREATE TABLE IF NOT EXISTS folders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                color TEXT DEFAULT '#38bdf8',
                icon TEXT DEFAULT '',
                owner_id INTEGER NOT NULL,
                FOREIGN KEY (owner_id) REFERENCES users(id)
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS folder_shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                folder_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                permission TEXT NOT NULL DEFAULT 'read',
                UNIQUE(folder_id, user_id)
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                author TEXT NOT NULL,
                last_editor TEXT,
                created_at TEXT NOT NULL,
                folder_id INTEGER,
                owner_id INTEGER NOT NULL
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                size_label TEXT NOT NULL,
                uploaded_by TEXT NOT NULL,
                uploaded_at TEXT NOT NULL,
                folder_id INTEGER,
                note_id INTEGER,
                owner_id INTEGER NOT NULL
            )
            """
        )
        db.commit()
    finally:
        db.close()


def has_any_user() -> bool:
    row = get_db().execute("SELECT 1 FROM users LIMIT 1").fetchone()
    return row is not None


# --- Berechtigungen ---
# Rollen: 'owner' > 'edit' > 'read' > None (kein Zugriff)
def folder_role(db, folder_id, user_id):
    row = db.execute("SELECT owner_id FROM folders WHERE id = ?", (folder_id,)).fetchone()
    if not row:
        return None
    if row["owner_id"] == user_id:
        return "owner"
    share = db.execute(
        "SELECT permission FROM folder_shares WHERE folder_id = ? AND user_id = ?",
        (folder_id, user_id),
    ).fetchone()
    if share and share["permission"] in ("read", "edit"):
        return share["permission"]
    return None


def note_role(db, note_id, user_id):
    row = db.execute("SELECT owner_id, folder_id FROM notes WHERE id = ?", (note_id,)).fetchone()
    if not row:
        return None
    if row["owner_id"] == user_id:
        return "owner"
    if row["folder_id"]:
        role = folder_role(db, row["folder_id"], user_id)
        return "edit" if role == "owner" else role
    return None


def file_role(db, file_id, user_id):
    row = db.execute(
        "SELECT owner_id, folder_id, note_id FROM files WHERE id = ?", (file_id,)
    ).fetchone()
    if not row:
        return None
    if row["owner_id"] == user_id:
        return "owner"
    if row["note_id"]:
        return note_role(db, row["note_id"], user_id)
    if row["folder_id"]:
        role = folder_role(db, row["folder_id"], user_id)
        return "edit" if role == "owner" else role
    return None


def can_edit(role) -> bool:
    return role in ("owner", "edit")


# --- Login-Sperre gegen Brute-Force (pro Prozess, Fenster 15 Min, max. 5 Fehlversuche) ---
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_MAX_FAILURES = 5
_failed_logins = defaultdict(list)


def _recent_failures(key):
    now = time.time()
    recent = [t for t in _failed_logins.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
    _failed_logins[key] = recent
    return recent


def login_blocked(key) -> bool:
    return len(_recent_failures(key)) >= LOGIN_MAX_FAILURES


def record_login_failure(key):
    _recent_failures(key)
    _failed_logins[key].append(time.time())


def clear_login_failures(key):
    _failed_logins.pop(key, None)


# --- Auth-Helfer ---
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


def password_valid(pw: str) -> bool:
    return all(
        (
            len(pw) >= 10,
            bool(re.search(r"[A-ZÄÖÜ]", pw)),
            bool(re.search(r"[a-zäöüß]", pw)),
            bool(re.search(r"\d", pw)),
            bool(re.search(r"[^A-Za-zÄÖÜäöüß0-9]", pw)),
        )
    )


def format_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"
