import re
import sqlite3
import threading
import time
from functools import wraps
from pathlib import Path

import nh3
from flask import g, redirect, request, session, url_for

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
MIN_USERNAME_LENGTH = 3
MAX_USERNAME_LENGTH = 64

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
            # Erhoeht sich bei Passwort-Reset: alte Sessions werden dann ungueltig.
            ("session_version", "ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0"),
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
    # Liegt die Notiz in einem Ordner, entscheidet allein das Ordner-Recht, auch fuer den Autor.
    # Sonst behielte der Autor nach einem Entzug der Freigabe vollen Zugriff auf die Notiz.
    if row["folder_id"]:
        role = folder_role(db, row["folder_id"], user_id)
        if role == "owner":
            return "owner" if row["owner_id"] == user_id else "edit"
        return role
    return "owner" if row["owner_id"] == user_id else None


def file_role(db, file_id, user_id):
    row = db.execute(
        "SELECT owner_id, folder_id, note_id FROM files WHERE id = ?", (file_id,)
    ).fetchone()
    if not row:
        return None
    # Haengt die Datei noch an einer existierenden Notiz, gilt deren Recht. Verweist note_id
    # auf eine geloeschte Notiz, faellt die Pruefung auf den Ordner bzw. den Eigentuemer zurueck.
    if row["note_id"] and db.execute("SELECT 1 FROM notes WHERE id = ?", (row["note_id"],)).fetchone():
        return note_role(db, row["note_id"], user_id)
    if row["folder_id"]:
        role = folder_role(db, row["folder_id"], user_id)
        if role == "owner":
            return "owner" if row["owner_id"] == user_id else "edit"
        return role
    return "owner" if row["owner_id"] == user_id else None


def can_edit(role) -> bool:
    return role in ("owner", "edit")


# --- Rate-Limits (Login, Registrierung) ---
class Throttle:
    """Zaehlt Ereignisse pro Schluessel in einem gleitenden Fenster.

    Ist ein Schluessel gesperrt (max_failures Ereignisse im Fenster), bleibt er gesperrt, bis
    seine Ereignisse aus dem Fenster fallen. Speicher ist auf max_keys begrenzt. Ist der Speicher
    voll, werden zuerst abgelaufene Eintraege entfernt, danach die Schluessel mit den wenigsten
    Ereignissen, die nicht gesperrt sind. Gesperrte Schluessel werden nie verdraengt. Sind alle
    Schluessel gesperrt, wird fuer neue Schluessel nichts gespeichert. Diese gelten dann als nicht
    gesperrt (fail-open). Der IP-Zaehler begrenzt dies: ein Angreifer braucht pro IP 30 Fehlversuche,
    bevor er neue Schluessel ueberhaupt verdraengen kann.
    """

    def __init__(self, window_seconds, max_failures, max_keys=10_000):
        self.window = window_seconds
        self.max_failures = max_failures
        self.max_keys = max_keys
        self._entries = {}  # key -> Liste der Zeitpunkte (time.time())
        self._lock = threading.Lock()

    def _recent(self, key, now):
        """Muss unter self._lock aufgerufen werden."""
        recent = [t for t in self._entries.get(key, ()) if now - t < self.window]
        if recent:
            self._entries[key] = recent
        else:
            self._entries.pop(key, None)
        return recent

    def _blocked(self, key, now):
        return len(self._recent(key, now)) >= self.max_failures

    def _make_room(self, now):
        """Muss unter self._lock aufgerufen werden. Gibt False zurueck, wenn kein Platz frei wird."""
        # Alle Listen auf gueltige Zeitpunkte kuerzen; leere Schluessel werden entfernt.
        for key in list(self._entries):
            self._recent(key, now)
        if len(self._entries) < self.max_keys:
            return True
        candidates = sorted(
            (len(ts), k) for k, ts in self._entries.items() if len(ts) < self.max_failures
        )
        if not candidates:
            return False
        for _, key in candidates[: max(1, self.max_keys // 10)]:
            del self._entries[key]
        return True

    def is_blocked(self, key) -> bool:
        with self._lock:
            return self._blocked(key, time.time())

    def record(self, key):
        now = time.time()
        with self._lock:
            if key not in self._entries and not self._make_room(now):
                return
            recent = self._recent(key, now)
            recent.append(now)
            self._entries[key] = recent

    def clear(self, key):
        with self._lock:
            self._entries.pop(key, None)

    def __len__(self):
        with self._lock:
            return len(self._entries)


# Login: Schluessel IP|Benutzername (5 Fehlversuche / 15 Min) und IP allein (30 / 15 Min).
# Die IP-Grenze verhindert, dass ein Angreifer mit vielen Benutzernamen die Paar-Eintraege
# verdraengt. Die IP kommt von request.remote_addr; X-Forwarded-For wirkt nur mit TRUST_PROXY=1.
LOGIN_WINDOW_SECONDS = 15 * 60
login_pair_throttle = Throttle(LOGIN_WINDOW_SECONDS, max_failures=5)
login_ip_throttle = Throttle(LOGIN_WINDOW_SECONDS, max_failures=30)
# Registrierung: 5 Kontoanlagen pro IP und Stunde (zaehlt nur Versuche, die hashen).
register_throttle = Throttle(60 * 60, max_failures=5)


# --- Auth-Helfer ---
def _unauthenticated():
    # Requests mit CSRF-Header kommen von fetch() im Dashboard: 401 statt Redirect auf die Login-Seite,
    # sonst wuerde fetch() der Weiterleitung folgen und eine 200-Antwort melden.
    if request.headers.get("X-CSRF-Token"):
        return {"error": "Nicht angemeldet"}, 401
    return redirect(url_for("auth.login"))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")
        if user_id is None:
            return _unauthenticated()
        # Session gilt nur, solange die Version des Benutzers unveraendert ist (z. B. nach Passwort-Reset).
        row = get_db().execute("SELECT session_version FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None or session.get("sv") != row["session_version"]:
            session.clear()
            return _unauthenticated()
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
