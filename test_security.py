"""Sicherheitstests. Ausfuehren: SECRET_KEY=test-key python3 test_security.py

Nutzt eine temporaere Datenbank und temporaere Upload-Ordner; das echte vault.db bleibt unberuehrt.
"""
import atexit
import io
import os
import sys
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path

os.environ.setdefault("SECRET_KEY", "test-key-123")
os.environ.pop("TRUST_PROXY", None)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import database  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="sv-test-"))
atexit.register(shutil.rmtree, TMP, True)  # auch bei Exception im Test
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
def reset_throttles():
    for t in (database.login_pair_throttle, database.login_ip_throttle, database.register_throttle):
        t._entries.clear()


reset_throttles()
atk = client()
for i in range(5):
    atk.environ_base["REMOTE_ADDR"] = "203.0.113.7"
    atk.post("/login", data={"username": "alice", "password": "falsch"}, headers={"X-Forwarded-For": f"10.0.0.{i}"})
atk.environ_base["REMOTE_ADDR"] = "203.0.113.7"
r = atk.post("/login", data={"username": "alice", "password": PW}, headers={"X-Forwarded-For": "10.9.9.9"})
check("Sperre greift trotz wechselnder X-Forwarded-For", b"Zu viele" in r.data)

reset_throttles()

# --- Rate-Limit Throttle-Klasse ---
from database import Throttle  # noqa: E402

t = Throttle(900, 5, max_keys=100)
for _ in range(5):
    t.record("blocked")
check("Throttle: Schluessel nach 5 Fehlern gesperrt", t.is_blocked("blocked"))
for i in range(1000):
    t.record(f"other{i}")
check("Throttle: Speicher bleibt begrenzt", len(t) <= 100)
check("Throttle: gesperrter Schluessel wird nicht verdraengt", t.is_blocked("blocked"))

t = Throttle(900, 5, max_keys=50)
for i in range(50):
    for _ in range(5):
        t.record(f"full{i}")
t.record("neu")
check("Throttle: alles gesperrt -> neuer Schluessel nicht gespeichert (fail-open)", not t.is_blocked("neu") and len(t) == 50)

t = Throttle(900, 5, max_keys=10)
t.record("x")
t.clear("x")
check("Throttle: clear entfernt Schluessel", len(t) == 0)

# --- Login: IP-Grenze gegen Verdraengung ueber viele Benutzernamen ---
reset_throttles()
spray = client()
spray.environ_base["REMOTE_ADDR"] = "198.51.100.20"
for i in range(30):
    spray.post("/login", data={"username": f"nobody{i}", "password": "falsch"})
r = spray.post("/login", data={"username": "alice", "password": PW})
check("Login: IP-Grenze sperrt nach 30 Fehlern trotz anderer Namen", b"Zu viele" in r.data)
other = client()
other.environ_base["REMOTE_ADDR"] = "198.51.100.21"
r = other.post("/login", data={"username": "alice", "password": PW})
check("Login: andere IP bleibt moeglich", b"Zu viele" not in r.data)

reset_throttles()
pair = client()
pair.environ_base["REMOTE_ADDR"] = "198.51.100.30"
for _ in range(5):
    pair.post("/login", data={"username": "alice", "password": "falsch"})
check("Login: Paar gesperrt nach 5 Fehlern", database.login_pair_throttle.is_blocked("198.51.100.30|alice"))

# --- Registrierung: Rate-Limit pro IP ---
reset_throttles()
reg = client()
reg.environ_base["REMOTE_ADDR"] = "198.51.100.40"
for i in range(5):
    name = f"reguser{i}"
    reg.post("/register", data={"username": name, "password": PW, "password_confirm": PW})
rr = reg.post("/register", data={"username": "reguser9", "password": PW, "password_confirm": PW})
con = db()
check("Registrierung: 6. Konto von IP gesperrt", b"Zu viele" in rr.data)
check("Registrierung: gesperrtes Konto nicht angelegt", con.execute("SELECT COUNT(*) FROM users WHERE username='reguser9'").fetchone()[0] == 0)
check("Registrierung: 5 Konten angelegt", con.execute("SELECT COUNT(*) FROM users WHERE username LIKE 'reguser%'").fetchone()[0] == 5)
con.close()
reg2 = client()
reg2.environ_base["REMOTE_ADDR"] = "198.51.100.41"
r = reg2.post("/register", data={"username": "reguser10", "password": PW, "password_confirm": PW})
check("Registrierung: andere IP nicht betroffen", r.status_code == 302)

os.environ["ALLOW_REGISTRATION"] = "0"
check("ALLOW_REGISTRATION=0: GET /register -> 404", client().get("/register").status_code == 404)
check("ALLOW_REGISTRATION=0: POST /register -> 404", client().post("/register", data={"username": "nope1", "password": PW, "password_confirm": PW}).status_code == 404)
check("ALLOW_REGISTRATION=0: Login ohne Registrierungs-Link", b"/register" not in client().get("/login").data)
os.environ["ALLOW_REGISTRATION"] = "1"
check("ALLOW_REGISTRATION=1: Login mit Registrierungs-Link", b"/register" in client().get("/login").data)

# --- Sessions nach Passwort-Reset ---
import manage  # noqa: E402
reset_throttles()
ca = client()
ca.environ_base["REMOTE_ADDR"] = "198.51.100.50"
login(ca, "reguser0")
check("Session: Login funktioniert", ca.get("/dashboard").status_code == 200)
old_getpass = manage.getpass.getpass
PW2 = "Zyxwvutsrq2!a"
manage.getpass.getpass = lambda prompt="": PW2
try:
    with appmod.app.app_context():
        rc = manage.reset_password("reguser0")
finally:
    manage.getpass.getpass = old_getpass
check("reset-password laeuft", rc == 0)
r = ca.get("/dashboard")
check("Session nach Reset ungueltig -> Redirect", r.status_code == 302 and "/login" in r.headers.get("Location", ""))
check("alte Session: Passwort-Login mit altem PW schlaegt fehl", b"Ung" in client().post("/login", data={"username": "reguser0", "password": PW}).data)
ca2 = client()
login(ca2, "reguser0", PW2)
check("neuer Login nach Reset funktioniert", ca2.get("/dashboard").status_code == 200)

# --- Logout: nur POST, mit CSRF ---
la = client()
la.environ_base["REMOTE_ADDR"] = "198.51.100.60"
login(la, "reguser1")
check("Logout per GET -> 405", la.get("/logout").status_code == 405)
check("GET /logout ließ Session bestehen", la.get("/dashboard").status_code == 200)
appmod.app.config["WTF_CSRF_ENABLED"] = True
r = la.post("/logout", data={})
appmod.app.config["WTF_CSRF_ENABLED"] = False
check("Logout ohne CSRF-Token -> 400", r.status_code == 400)
check("Session nach fehlendem CSRF-Token bestehen", la.get("/dashboard").status_code == 200)
r = la.post("/logout", data={})
check("Logout per POST -> Redirect auf Login", r.status_code == 302 and "/login" in r.headers.get("Location", ""))
check("Session nach Logout ungueltig", la.get("/dashboard").status_code == 302)

# --- folder-style Validierung ---
con = db()
uid_a = con.execute("SELECT id FROM users WHERE username='alice'").fetchone()["id"]
con.execute("INSERT INTO folders (name, owner_id) VALUES ('StyleTest', ?)", (uid_a,))
con.commit()
fid_s = con.execute("SELECT id FROM folders WHERE name='StyleTest'").fetchone()["id"]
con.close()
fa = client()
login(fa, "alice")
url = f"/folder-style/{fid_s}"
check("folder-style: Liste -> 400", fa.post(url, json=["x"]).status_code == 400)
check("folder-style: String -> 400", fa.post(url, json="x").status_code == 400)
check("folder-style: kein JSON -> 400", fa.post(url, data="x", content_type="text/plain").status_code == 400)
check("folder-style: Farbe ohne # -> 400", fa.post(url, json={"color": "red"}).status_code == 400)
check("folder-style: Farbe als Zahl -> 400", fa.post(url, json={"color": 123}).status_code == 400)
check("folder-style: Farbe 3-stellig -> 400", fa.post(url, json={"color": "#fff"}).status_code == 400)
check("folder-style: Icon zu lang -> 400", fa.post(url, json={"icon": "x" * 100}).status_code == 400)
check("folder-style: Icon mit Zeilenumbruch -> 400", fa.post(url, json={"icon": "a\nb"}).status_code == 400)
check("folder-style: Icon als Liste -> 400", fa.post(url, json={"icon": ["a"]}).status_code == 400)
check("folder-style: gueltige Farbe -> 200", fa.post(url, json={"color": "#4ade80"}).status_code == 200)
check("folder-style: Emoji-Icon -> 200", fa.post(url, json={"icon": "🔒"}).status_code == 200)
check("folder-style: leeres Icon -> 200", fa.post(url, json={"icon": ""}).status_code == 200)
check("folder-style: leeres Objekt -> 200", fa.post(url, json={}).status_code == 200)
con = db()
row = con.execute("SELECT color, icon FROM folders WHERE id=?", (fid_s,)).fetchone()
check("folder-style: Werte gespeichert", row["color"] == "#4ade80" and row["icon"] == "")
con.close()
check("folder-style: fremder Ordner -> 404", b.post(url, json={"color": "#4ade80"}).status_code == 404)

# --- delete-note: Anhaenge bleiben im Ordner erreichbar ---
fid_c = int(a.post("/create-folder", data={"name": "KeepFiles"}).headers["Location"].split("folder=")[1])
a.post(f"/share-folder/{fid_c}", data={"username": "bob", "permission": "read"})
a.post("/dashboard", data={"title": "MitAnhang", "content": "<p>x</p>", "folder_id": str(fid_c)})
con = db()
nid_c = con.execute("SELECT id FROM notes WHERE title='MitAnhang'").fetchone()["id"]
con.close()
upload(a, {"note_id": str(nid_c), "folder_id": str(fid_c)}, "anhang.txt")
con = db()
fileid_c = con.execute("SELECT id FROM files WHERE filename='anhang.txt'").fetchone()["id"]
con.close()
check("Anhang vor Notiz-Loeschen fuer Bob lesbar", b.get(f"/download-file/{fileid_c}").status_code == 200)
a.post(f"/delete-note/{nid_c}", data={"folder_id": str(fid_c)})
con = db()
fr = con.execute("SELECT note_id, folder_id FROM files WHERE id=?", (fileid_c,)).fetchone()
con.close()
check("delete-note: note_id der Datei geleert", fr["note_id"] is None)
check("delete-note: folder_id der Datei bleibt", fr["folder_id"] == fid_c)
check("Anhang nach Notiz-Loeschen fuer Bob lesbar", b.get(f"/download-file/{fileid_c}").status_code == 200)
check("Anhang nach Notiz-Loeschen fuer Eigentuemer lesbar", a.get(f"/download-file/{fileid_c}").status_code == 200)

# --- file_role: verwaiste note_id (Altbestand) ---
con = db()
con.execute("UPDATE files SET note_id = 987654 WHERE id = ?", (fileid_c,))
con.commit()
con.close()
con = sqlite3.connect(database.DB_PATH)
con.row_factory = sqlite3.Row
uid_b = con.execute("SELECT id FROM users WHERE username='bob'").fetchone()["id"]
check("file_role: verwaiste note_id faellt auf Ordner zurueck", database.file_role(con, fileid_c, uid_b) == "read")
con.close()

# --- Runde 3: Ordnername in JS, Upload-Konsistenz, Throttle-Verdraengung, Filter, create-user, HTTPS ---
TPL = (Path(__file__).resolve().parent / "templates" / "dashboard.html").read_text(encoding="utf-8")
check("Template: kein | safe mehr", "| safe" not in TPL)
check("Template: Ordnername als JSON statt HTML-escaped", '"{{ (active_folder_name' not in TPL and "tojson }}" in TPL)
check("Template: Bild-Vorschau ohne innerHTML-Interpolation", 'alt="${fileName}"' not in TPL)

fid_x = int(a.post("/create-folder", data={"name": 'Ende"</script><script>alert(7)</script>'}).headers["Location"].split("folder=")[1])
r = a.get(f"/dashboard?folder={fid_x}")
check("Dashboard mit boesem Ordnernamen: 200", r.status_code == 200)
check("Ordnername bricht JS-String nicht aus", b"</script><script>alert(7)" not in r.data)

fid_m = int(a.post("/create-folder", data={"name": "MismatchOrdner"}).headers["Location"].split("folder=")[1])
r = upload(a, {"note_id": str(nid_a2), "folder_id": str(fid_m)}, "mismatch.txt")
check("upload: Notiz aus anderem Ordner -> 400", r.status_code == 400)
con = db()
check("upload: Datei bei Ordner-Mismatch nicht gespeichert", con.execute("SELECT COUNT(*) FROM files WHERE filename='mismatch.txt'").fetchone()[0] == 0)
con.close()
a.post("/dashboard", data={"title": "InMismatch", "content": "<p>x</p>", "folder_id": str(fid_m)})
con = db()
nid_m = con.execute("SELECT id FROM notes WHERE title='InMismatch'").fetchone()["id"]
con.close()
r = upload(a, {"note_id": str(nid_m), "folder_id": str(fid_m)}, "match.txt")
check("upload: Notiz im selben Ordner -> Redirect", r.status_code == 302)

# Throttle: teilweise abgelaufene Eintraege zaehlen nur gueltige Zeitpunkte
t = Throttle(100, 5, max_keys=10)
now_ = time.time()
t._entries = {f"p{i}": [now_ - 200] * 4 + [now_ - 1] for i in range(10)}
t.record("neu2")
check("Throttle: teilweise abgelaufene Schluessel werden verdraengt", "neu2" in t._entries and len(t) <= 10)

# Jinja-Filter sanitize
rendered = app.jinja_env.from_string("{{ x | sanitize }}").render(x="<p>ok</p><script>alert(1)</script>")
check("Filter sanitize: Script entfernt, Inhalt bleibt", "<p>ok</p>" in rendered and "<script" not in rendered)

# create-user: Konto anlegen, bestehende Sessions bleiben gueltig
old_getpass = manage.getpass.getpass
manage.getpass.getpass = lambda prompt="": PW
try:
    with appmod.app.app_context():
        rc_new = manage.create_user("neuuser1")
        rc_dup = manage.create_user("alice")
    manage.getpass.getpass = lambda prompt="": "kurz"
    with appmod.app.app_context():
        rc_weak = manage.create_user("neuuser2")
finally:
    manage.getpass.getpass = old_getpass
check("create-user: Konto angelegt", rc_new == 0)
check("create-user: Login mit neuem Konto", client().post("/login", data={"username": "neuuser1", "password": PW}).status_code == 302)
check("create-user: vorhandener Name abgelehnt", rc_dup == 1)
check("create-user: schwaches Passwort -> kein Konto", rc_weak == 1)
check("create-user: Session von alice bleibt gueltig", a.get("/dashboard").status_code == 200)

# HTTPS-Erkennung
_https_keys = ("USE_HTTPS", "SSL_CERT", "SSL_KEY")
_saved_env = {k: os.environ.pop(k, None) for k in _https_keys}
check("HTTPS: ohne Einstellung aus", appmod.https_enabled() is False)
os.environ["SSL_CERT"] = "/x/cert.pem"
os.environ["SSL_KEY"] = "/x/key.pem"
check("HTTPS: SSL_CERT und SSL_KEY -> an", appmod.https_enabled() is True)
os.environ.pop("SSL_KEY")
check("HTTPS: nur SSL_CERT -> aus", appmod.https_enabled() is False)
os.environ["USE_HTTPS"] = "1"
check("HTTPS: USE_HTTPS=1 -> an", appmod.https_enabled() is True)
for k in _https_keys:
    os.environ.pop(k, None)
for k, v in _saved_env.items():
    if v is not None:
        os.environ[k] = v

# --- Runde 4: .env in app.py, 401 fuer fetch, Ordner aus Notiz, Benutzernamen-Grenzen ---
import subprocess  # noqa: E402

_repo = Path(__file__).resolve().parent
_envtest = Path(tempfile.mkdtemp(prefix="sv-env-"))
atexit.register(shutil.rmtree, _envtest, True)  # auch bei Exception im Test
shutil.copytree(_repo, _envtest / "r", ignore=shutil.ignore_patterns(
    "__pycache__", "instance", "uploads", ".git", "*.db", ".env", "*.sqlite*"))
_env_base = {k: v for k, v in os.environ.items() if k != "SECRET_KEY"}
_probe = [sys.executable, "-c", "import app; print('STARTED')"]
# manage.py importiert app.py erst im __main__-Block; reset-password mit unbekanntem Namen bricht danach ohne Eingabe ab (Code 1).
_mg_probe = [sys.executable, "manage.py", "reset-password", "niemand"]
_no_env = subprocess.run(_probe, cwd=_envtest / "r", env=_env_base, capture_output=True, text=True)
check("ohne .env und SECRET_KEY: Start scheitert", _no_env.returncode != 0 and "SECRET_KEY" in _no_env.stderr)
_mg_no = subprocess.run(_mg_probe, cwd=_envtest / "r", env=_env_base, capture_output=True, text=True)
check("manage.py ohne .env und SECRET_KEY: scheitert", _mg_no.returncode != 0 and "SECRET_KEY" in _mg_no.stderr)
(_envtest / "r" / ".env").write_text("SECRET_KEY=from-dotenv-file\n", encoding="utf-8")
_with_env = subprocess.run(_probe, cwd=_envtest / "r", env=_env_base, capture_output=True, text=True)
check("app.py laedt .env selbst (ohne Umgebungsvariable)", _with_env.returncode == 0 and "STARTED" in _with_env.stdout)
_mg = subprocess.run(_mg_probe, cwd=_envtest / "r", env=_env_base, capture_output=True, text=True)
check("manage.py laedt .env: reset-password laeuft bis zur Benutzersuche", _mg.returncode == 1 and "Kein Benutzer" in _mg.stderr)

anon = client()
r = anon.post(f"/note/{nid_a2}", data={"title": "x"}, headers={"X-CSRF-Token": "t"})
check("fetch ohne Session -> 401 statt Redirect", r.status_code == 401)
r = anon.post(f"/note/{nid_a2}", data={"title": "x"})
check("Browser-POST ohne Session -> weiter Redirect", r.status_code == 302)

# Upload: Ordner aus Notiz uebernehmen
upload(a, {"note_id": str(nid_m)}, "adopt.txt")
con = db()
check("upload ohne Ordner: Ordner der Notiz uebernommen", con.execute("SELECT folder_id FROM files WHERE filename='adopt.txt'").fetchone()["folder_id"] == fid_m)
check("upload ohne Ordner, Notiz ohne Ordner: folder NULL", con.execute("SELECT folder_id FROM files WHERE filename='ok.txt'").fetchone()["folder_id"] is None)
con.close()
r = upload(a, {"note_id": str(nid_m), "folder_id": str(fid_c)}, "wrong.txt")
check("upload: Notiz in anderem Ordner als gewaehlt -> 400", r.status_code == 400)

# Benutzernamen: CLI
old_getpass = manage.getpass.getpass
manage.getpass.getpass = lambda prompt="": PW
try:
    with appmod.app.app_context():
        rc_blank = manage.create_user("   ")
        rc_long = manage.create_user("u" * 65)
        rc_strip = manage.create_user("  neuuser3  ")
finally:
    manage.getpass.getpass = old_getpass
check("create-user: nur Leerzeichen abgelehnt", rc_blank == 1)
check("create-user: 65 Zeichen abgelehnt", rc_long == 1)
con = db()
check("create-user: Name wird getrimmt", rc_strip == 0 and con.execute("SELECT COUNT(*) FROM users WHERE username='neuuser3'").fetchone()[0] == 1)
con.close()

# Benutzernamen: Web-Registrierung
reg3 = client()
reg3.environ_base["REMOTE_ADDR"] = "198.51.100.80"
r = reg3.post("/register", data={"username": "u" * 65, "password": PW, "password_confirm": PW})
check("Registrierung: 65 Zeichen abgelehnt", b"64 Zeichen" in r.data)
con = db()
check("Registrierung: zu langer Name nicht angelegt", con.execute("SELECT COUNT(*) FROM users WHERE username=?", ("u" * 65,)).fetchone()[0] == 0)
con.close()

# --- Runde 5: Login-Name-Laenge, Ordner-Entzug, Lesemodus, SVG-Vorschau ---
# Login: 70000-Zeichen-Name fuellt weder Pair-Throttle noch Antwort
_long_ip = "198.51.100.90"
lg = client()
lg.environ_base["REMOTE_ADDR"] = _long_ip
_long_name = "L" * 70000
for _ in range(30):
    lg.post("/login", data={"username": _long_name, "password": PW})
_ip_entries = len(database.login_ip_throttle._entries.get(_long_ip, ()))
check("Login: 30 ueberlange Versuche zaehlen gegen IP", _ip_entries == 30)
for _ in range(5):
    lg.post("/login", data={"username": _long_name, "password": PW})
check("Login: gesperrte IP mit ueberlangem Namen haengt keine Zeitstempel an",
      len(database.login_ip_throttle._entries.get(_long_ip, ())) == _ip_entries)
check("Login: langer Name legt keinen Pair-Throttle-Eintrag an", len(database.login_pair_throttle._entries) == 0)
r = lg.post("/login", data={"username": _long_name, "password": PW})
check("Login: langer Name wird nicht in der Antwort gespiegelt", _long_name.encode() not in r.data)
r = lg.post("/login", data={"username": "alice", "password": PW})
check("Login: nach langen Versuchen IP-Sperre greift", b"Zu viele" in r.data)

# Ordner-Entzug: Bob's Notiz und Datei im geteilten Ordner verlieren Zugriff
fid_r = int(a.post("/create-folder", data={"name": "R5Ordner"}).headers["Location"].split("folder=")[1])
a.post(f"/share-folder/{fid_r}", data={"username": "bob", "permission": "edit"})
b.post("/dashboard", data={"title": "R5BobNotiz", "content": "<p>bob</p>", "folder_id": str(fid_r)})
con = db()
nid_r = con.execute("SELECT id FROM notes WHERE title='R5BobNotiz'").fetchone()["id"]
bob_id = con.execute("SELECT id FROM users WHERE username='bob'").fetchone()["id"]
con.close()
upload(b, {"note_id": str(nid_r), "folder_id": str(fid_r)}, "r5bob.txt")
con = db()
fid_file_r = con.execute("SELECT id FROM files WHERE filename='r5bob.txt'").fetchone()["id"]
con.close()
a.post(f"/note/{nid_r}", data={"title": "R5BobNotiz", "content": "<p>alice</p>"})
r = b.get(f"/note/{nid_r}")
check("Bob vor Entzug: Notiz lesbar", r.status_code == 200)
a.post(f"/unshare-folder/{fid_r}/{bob_id}", data={})
check("nach Entzug: Bob GET Notiz -> 404", b.get(f"/note/{nid_r}").status_code == 404)
check("nach Entzug: Bob POST Notiz -> 404", b.post(f"/note/{nid_r}", data={"title": "x", "content": "y"}).status_code == 404)
check("nach Entzug: Bob Download Datei -> 404", b.get(f"/download-file/{fid_file_r}").status_code == 404)
check("nach Entzug: Notiz nicht im Dashboard von Bob", b"R5BobNotiz" not in b.get("/dashboard").data)
con = db()
check("nach Entzug: Notiz bleibt in Alice' Ordner", con.execute("SELECT folder_id FROM notes WHERE id=?", (nid_r,)).fetchone()["folder_id"] == fid_r)
con.close()
r = a.get(f"/note/{nid_r}")
check("Alice behaelt Zugriff auf Notiz", r.status_code == 200)
check("Alice sieht spaeter hinzugefuegte Notiz-Inhalte", b"alice" in r.data)

# Lesemodus: Bob hat nur Leserecht
fid_ro = int(a.post("/create-folder", data={"name": "R5Lesen"}).headers["Location"].split("folder=")[1])
a.post("/dashboard", data={"title": "R5Lesen", "content": "<p>nur lesen</p>", "folder_id": str(fid_ro)})
con = db()
nid_ro = con.execute("SELECT id FROM notes WHERE title='R5Lesen'").fetchone()["id"]
con.close()
a.post(f"/share-folder/{fid_ro}", data={"username": "bob", "permission": "read"})
r = b.get(f"/note/{nid_ro}")
check("Lesemodus: contenteditable=false", b'contenteditable="false"' in r.data)
check("Lesemodus: kein Speichern-Button", b"Speichern" not in r.data)
r = b.post(f"/note/{nid_ro}", data={"title": "x", "content": "<p>hack</p>"})
check("Lesemodus: POST -> 403", r.status_code == 403)
r = a.get(f"/note/{nid_ro}")
check("Eigentuemer: contenteditable=true", b'contenteditable="true"' in r.data)

# SVG nicht als Bild-Vorschau im Dashboard
_dash_tpl = (_repo_tpl := Path(__file__).resolve().parent / "templates" / "dashboard.html").read_text(encoding="utf-8")
check("Dashboard: SVG nicht in Bild-Vorschau-Regex", "svg)$" not in _dash_tpl)

# --- Ergebnis ---
failed = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} bestanden")
sys.exit(1 if failed else 0)
