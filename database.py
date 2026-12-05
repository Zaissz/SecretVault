import re
import sqlite3
import threading
import time
from functools import wraps
from pathlib import Path

import nh3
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
MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 128  # Obergrenze: verhindert uebergrosse Eingaben beim Hashing

# --- HTML-Sanitizer fuer Notizen (Schutz gegen Stored XSS) ---
# Basis: nh3 (html5ever). Erlaubt wird nur, was hier steht;
# alles andere wird entfernt. Inline-Styles werden zusaetzlich gegen eine
# Property-Allowlist und eine Wertsyntax geprueft.
ALLOWED_TAGS = {
    "p", "br", "b", "strong", "i", "em", "u", "s", "strike",
    "ul", "ol", "li", "h1", "h2", "h3", "div", "span", "font",
}
ALLOWED_ATTRS = {"style", "color", "face", "size"}
ALLOWED_CSS_PROPS = {
    "color", "background-color", "text-align",
    "font-weight", "font-style", "text-decoration",
}
_CSS_DECL_RE = re.compile(r"^\s*([A-Za-z-]+)\s*:\s*([^\s;:<>\"'\\][^;:<>\"'\\]{0,119}?)\s*$")
_CSS_SAFE_VALUE_RE = re.compile(r"^[#A-Za-z0-9 ,.%()+-]+$")


def _clean_style(value):
    parts = []
    for decl in value.split(";"):
        m = _CSS_DECL_RE.match(decl)
        if not m:
            continue
        prop, val = m.group(1).lower(), m.group(2)
        if prop not in ALLOWED_CSS_PROPS or not _CSS_SAFE_VALUE_RE.match(val):
            continue
        if "url(" in val.lower() or "expression" in val.lower():
            continue
        parts.append(f"{prop}: {val}")
    return "; ".join(parts)


def _filter_attribute(tag, attr, value):
    if value is None:
        return None
    if attr == "style":
        return _clean_style(value) or None
    return value


def sanitize_html(raw_html):
    if not raw_html:
        return ""
    return nh3.clean(
        raw_html,
        tags=ALLOWED_TAGS,
        attributes={"*": ALLOWED_ATTRS},
        attribute_filter=_filter_attribute,
        clean_content_tags={"script", "style"},
        link_rel=None,
    )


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
# Schluessel ist IP|Benutzername. Die IP kommt ungefiltert von request.remote_addr;
# X-Forwarded-For wird nur mit TRUST_PROXY=1 (app.py) beruecksichtigt.
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_MAX_FAILURES = 5
LOGIN_MAX_TRACKED_KEYS = 10_000
_failed_logins = {}  # key -> Liste der Fehlzeitpunkte (time.time())
_login_lock = threading.Lock()


def _prune_expired(now):
    for key in [k for k, ts in _failed_logins.items() if not ts or now - ts[-1] >= LOGIN_WINDOW_SECONDS]:
        del _failed_logins[key]


def _recent_failures(key, now):
    """Muss unter _login_lock aufgerufen werden."""
    recent = [t for t in _failed_logins.get(key, ()) if now - t < LOGIN_WINDOW_SECONDS]
    if recent:
        _failed_logins[key] = recent
    else:
        _failed_logins.pop(key, None)
    return recent


def login_blocked(key) -> bool:
    with _login_lock:
        return len(_recent_failures(key, time.time())) >= LOGIN_MAX_FAILURES


def record_login_failure(key):
    now = time.time()
    with _login_lock:
        if key not in _failed_logins and len(_failed_logins) >= LOGIN_MAX_TRACKED_KEYS:
            _prune_expired(now)
            while len(_failed_logins) >= LOGIN_MAX_TRACKED_KEYS:
                # Dict behaelt Einfuegereihenfolge: aeltesten Eintrag verwerfen.
                _failed_logins.pop(next(iter(_failed_logins)))
        recent = _recent_failures(key, now)
        recent.append(now)
        _failed_logins[key] = recent


def clear_login_failures(key):
    with _login_lock:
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
            MIN_PASSWORD_LENGTH <= len(pw) <= MAX_PASSWORD_LENGTH,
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
