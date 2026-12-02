import re
import sqlite3
from functools import wraps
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