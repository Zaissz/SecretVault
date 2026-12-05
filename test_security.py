"""Sicherheitstests. Ausfuehren: SECRET_KEY=test-key python3 test_security.py

Nutzt eine temporaere Datenbank und temporaere Upload-Ordner; das echte vault.db bleibt unberuehrt.
"""
import io
import os
import sys
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("SECRET_KEY", "test-key-123")
os.environ.pop("TRUST_PROXY", None)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import database  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="sv-test-"))
database.DB_PATH = TMP / "test.db"
database.UPLOAD_ROOT = TMP / "uploads"
database.AVATAR_DIR = database.UPLOAD_ROOT / "avatars"
database.BG_DIR = database.UPLOAD_ROOT / "backgrounds"
database.FILES_DIR = database.UPLOAD_ROOT / "files"

import app as appmod  # noqa: E402
from app import app  # noqa: E402

app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)


PW = "Abcdefghi1!x"


def client():
    return app.test_client()


def login(c, u, p=PW):
    return c.post("/login", data={"username": u, "password": p})


def upload(c, data, name, payload=b"x"):
    return c.post(
        "/upload-file",
        data={**data, "file": (io.BytesIO(payload), name)},
        content_type="multipart/form-data",
    )


def db():
    con = sqlite3.connect(database.DB_PATH)
    con.row_factory = sqlite3.Row
    return con


# --- Setup ---
a = client()
a.post("/setup", data={"username": "alice", "password": PW, "password_confirm": PW})
b = client()
b.post("/register", data={"username": "bob", "password": PW, "password_confirm": PW})
login(a, "alice")
login(b, "bob")

# --- delete_folder: Fremdzugriff ---
fid_a = int(a.post("/create-folder", data={"name": "AliceOrdner"}).headers["Location"].split("folder=")[1])
a.post("/dashboard", data={"title": "AliceNotiz", "content": "<p>geheim</p>", "folder_id": str(fid_a)})
con = db()
nid_a = con.execute("SELECT id FROM notes WHERE folder_id=?", (fid_a,)).fetchone()["id"]
con.close()
upload(a, {"folder_id": str(fid_a)}, "alice.txt")

r = b.post(f"/delete-folder/{fid_a}", data={})
check("fremder delete-folder -> 404", r.status_code == 404)
con = db()
check("fremder delete-folder laesst Notiz im Ordner", con.execute("SELECT folder_id FROM notes WHERE id=?", (nid_a,)).fetchone()["folder_id"] == fid_a)
check("fremder delete-folder laesst Datei im Ordner", con.execute("SELECT COUNT(*) FROM files WHERE folder_id=?", (fid_a,)).fetchone()[0] == 1)
check("fremder delete-folder laesst Ordner bestehen", con.execute("SELECT COUNT(*) FROM folders WHERE id=?", (fid_a,)).fetchone()[0] == 1)
con.close()

# --- delete_folder: Eigentuemer, inkl. stale folder_shares ---
a.post(f"/share-folder/{fid_a}", data={"username": "bob", "permission": "read"})
con = db()
check("share angelegt", con.execute("SELECT COUNT(*) FROM folder_shares WHERE folder_id=?", (fid_a,)).fetchone()[0] == 1)
con.close()
r = a.post(f"/delete-folder/{fid_a}", data={})
check("Eigentuemer delete-folder -> Redirect", r.status_code == 302)
con = db()
check("Ordner geloescht", con.execute("SELECT COUNT(*) FROM folders WHERE id=?", (fid_a,)).fetchone()[0] == 0)
check("Notiz bleibt erhalten, ohne Ordner", con.execute("SELECT folder_id FROM notes WHERE id=?", (nid_a,)).fetchone()["folder_id"] is None)
check("folder_shares bereinigt", con.execute("SELECT COUNT(*) FROM folder_shares WHERE folder_id=?", (fid_a,)).fetchone()[0] == 0)
con.close()

# --- upload_file: note_id plus fremder folder_id ---
fid_b = int(b.post("/create-folder", data={"name": "BobOrdner"}).headers["Location"].split("folder=")[1])
a.post("/dashboard", data={"title": "AliceNotiz2", "content": "<p>x</p>"})
con = db()
nid_a2 = con.execute("SELECT id FROM notes WHERE title='AliceNotiz2'").fetchone()["id"]
con.close()
r = upload(a, {"note_id": str(nid_a2), "folder_id": str(fid_b)}, "mix.txt")
check("upload mit gueltiger note_id + fremdem folder_id -> 403", r.status_code == 403)
con = db()
check("kein Upload in fremden Ordner gespeichert", con.execute("SELECT COUNT(*) FROM files WHERE filename='mix.txt'").fetchone()[0] == 0)
con.close()
r = upload(a, {"note_id": str(nid_a2)}, "ok.txt")
check("upload nur mit eigener note_id -> Redirect", r.status_code == 302)

# --- preview_file: Allowlist ---
upload(a, {}, "evil.html", b"<script>alert(1)</script>")
upload(a, {}, "x.svg", b"<svg onload=alert(1)/>")
upload(a, {}, "pic.png", b"\x89PNG\r\n\x1a\n")
upload(a, {}, "doc.pdf", b"%PDF-1.4")
upload(a, {}, "data.bin", b"abc")
con = db()
ids = {r["filename"]: r["id"] for r in con.execute("SELECT id, filename FROM files")}
con.close()

def disp(fn):
    r = a.get(f"/preview-file/{ids[fn]}")
    return r, r.headers.get("Content-Disposition", ""), r.headers.get("Content-Security-Policy", "")

r, d, _ = disp("evil.html")
check("preview html -> attachment", d.startswith("attachment"))
r, d, _ = disp("x.svg")
check("preview svg -> attachment", d.startswith("attachment"))
r, d, _ = disp("data.bin")
check("preview unbekannter Typ -> attachment", d.startswith("attachment"))
r, d, csp = disp("pic.png")
check("preview png -> inline mit CSP", not d.startswith("attachment") and "default-src 'none'" in csp)
r, d, csp = disp("doc.pdf")
check("preview pdf -> inline", not d.startswith("attachment"))
check("preview nosniff gesetzt", r.headers.get("X-Content-Type-Options") == "nosniff")

# --- Sanitizer ---
s = database.sanitize_html
check("sanitize entfernt script", "<script" not in s("<p>a</p><script>alert(1)</script>"))
check("sanitize entfernt onerror", "onerror" not in s('<img src=x onerror="alert(1)">'))
check("sanitize entfernt javascript-href", "javascript" not in s('<a href="javascript:alert(1)">l</a>'))
check("sanitize entfernt style url()", "url(" not in s('<p style="background: url(http://x/a.png)">t</p>'))
check("sanitize entfernt expression()", "expression" not in s('<p style="color: expression(alert(1))">t</p>'))
check("sanitize erlaubt color-style", s('<span style="color: red">t</span>') == '<span style="color: red">t</span>')
check("sanitize entfernt fremde CSS-Props", "position" not in s('<p style="position: fixed; color: red">t</p>'))
check("sanitize entfernt Quote-Ausbruch", '"' not in s('<p style="color: red&quot; onmouseover=x">t</p>').split("style=")[-1][:1] or "onmouseover" not in s('<p style="color: red&quot; onmouseover=x">t</p>'))
check("sanitize behaelt font color", 'color="red"' in s('<font color="red">t</font>'))
check("sanitize entfernt style-Block mit Inhalt", "body" not in s("<style>body{display:none}</style><p>x</p>"))
check("sanitize leer", s("") == "" and s(None) == "")

# --- Passwort-Maximum ---
long_pw = "Aa1!" + "x" * 130
# Setup laeuft nur ohne Benutzer; hier nicht testbar, nutzt aber dieselbe Pruefung wie register.
check("password_valid: 128 ok", database.password_valid("Aa1!" + "x" * 124))
check("password_valid: 129 abgelehnt", not database.password_valid("Aa1!" + "x" * 125))
r = b.post("/register", data={"username": "dave", "password": long_pw, "password_confirm": long_pw})
con = db()
check("register: zu langes Passwort abgelehnt", con.execute("SELECT COUNT(*) FROM users WHERE username='dave'").fetchone()[0] == 0)
con.close()
lc = client()
r = lc.post("/login", data={"username": "alice", "password": PW + "y" * 200})
check("login: zu langes Passwort -> Fehlermeldung", "Ungültige".encode() in r.data)
check("login: zu langes Passwort -> keine Session", lc.get("/dashboard").status_code == 302)

# --- Login-Sperre ---
check("ProxyFix ohne TRUST_PROXY aus", type(app.wsgi_app).__name__ != "ProxyFix")
database._failed_logins.clear()
atk = client()
for i in range(5):
    atk.environ_base["REMOTE_ADDR"] = "203.0.113.7"
    atk.post("/login", data={"username": "alice", "password": "falsch"}, headers={"X-Forwarded-For": f"10.0.0.{i}"})
atk.environ_base["REMOTE_ADDR"] = "203.0.113.7"
r = atk.post("/login", data={"username": "alice", "password": PW}, headers={"X-Forwarded-For": "10.9.9.9"})
check("Sperre greift trotz wechselnder X-Forwarded-For", b"Zu viele" in r.data)

database._failed_logins.clear()
for i in range(database.LOGIN_MAX_TRACKED_KEYS + 500):
    database.record_login_failure(f"k{i}|u")
check("Throttle-Dict bleibt begrenzt", len(database._failed_logins) <= database.LOGIN_MAX_TRACKED_KEYS)
database._failed_logins.clear()

# --- Ergebnis ---
failed = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} bestanden")
sys.exit(1 if failed else 0)
