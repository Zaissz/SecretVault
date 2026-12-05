# 🔐 SecretVault

**SecretVault** ist eine selbst gehostete Web-Anwendung für Notizen, Ordner und Datei-Uploads. Sie läuft als Flask-App mit SQLite, hat ein Dark/Light-Theme mit anpassbaren Akzent- und Pastellfarben und einen Explorer-artigen Dashboard-Aufbau.

---

## ✨ Features

* **Authentifizierung & Ersteinrichtung**
  * Beim allerersten Start erscheint `/setup` zum Anlegen des Admin-Kontos. Danach ist es gesperrt.
  * Registrierung, Login und Logout. Benutzernamen: 3–64 Zeichen, führende und folgende Leerzeichen werden entfernt.
  * Passwörter: 10–128 Zeichen mit Groß-/Kleinbuchstaben, Zahl und Sonderzeichen. Hashing über Werkzeug (`scrypt`/`pbkdf2`).
  * Passwort-Reset nur per Kommandozeile (`manage.py reset-password`), nicht über das Web.
  * Login-Sperre: 5 Fehlversuche pro IP und Benutzername in 15 Minuten, zusätzlich 30 pro IP.
  * Registrierung: 5 Kontoanlagen pro IP und Stunde. `ALLOW_REGISTRATION=0` schaltet `/register` ab.
  * CSRF-Schutz über `Flask-WTF`, Session-Cookies mit `HttpOnly` und `SameSite=Lax`.
* **Ordner & Freigaben**
  * Eigene Ordner anlegen, farblich einfärben, mit Emoji/Icon versehen.
  * Ordner mit anderen Benutzern teilen, wahlweise **nur lesen (`read`)** oder **bearbeiten (`edit`)**.
  * Notizen und Dateien in einem fremden Ordner folgen dem Ordnerrecht des Empfängers. Wird die Freigabe entzogen, verliert der Empfänger den Zugriff auf alles im Ordner, auch auf Notizen und Dateien, die er selbst dort angelegt hat. Der Eigentümer behält immer Zugriff.
* **Notizen & Vollbild-Editor**
  * Detail- und Kachelansicht im Dashboard mit Live-Suche und Schnellvorschau.
  * Vollbild-Editor mit Formatierungsleiste (Überschriften, Fett/Kursiv/Unterstrichen/Durchgestrichen, Listen, Ausrichtung, Text- und Hervorhebungsfarben, Rückgängig/Wiederholen), Größenumschalter (`Kompakt`, `Breit`, `Vollbild`) und Wort-/Zeichenzähler.
  * Nur-Lese-Zugriff: Der Editor wird ohne Werkzeugleiste und Speichern-Button angezeigt, der Titel ist gesperrt. Ein POST wird trotzdem mit 403 abgelehnt.
  * Notiz-Inhalte werden beim Speichern serverseitig mit `nh3` bereinigt (Allowlist für Tags, Attribute und Inline-Styles).
* **Dateien & Vorschau**
  * Dateien an Notizen anhängen oder in Ordner hochladen, bis 25 MB pro Anfrage.
  * Inline-Vorschau nur für PNG, JPG, GIF, WebP und PDF, mit strenger Content-Security-Policy und `nosniff`.
  * Alle anderen Dateitypen (u. a. HTML, SVG, XML, JS, Text/Code) werden nur als Download ausgeliefert.
* **Theming**
  * Dark Mode und Light Mode, frei einstellbarer HSL-Farbton, Sättigung und Helligkeit/Pastell, Schnell-Presets.
  * Eigenes Profilbild und Hintergrundbild mit einstellbarem Blur.

---

## 🛡️ Sicherheit

| Bereich | Umsetzung |
| :--- | :--- |
| Passwort-Reset | Kein Reset über das Web. Nur per CLI durch den Betreiber. |
| Zugriffskontrolle | Notizen, Dateien und Ordner (inkl. `dashboard?folder=`) werden bei jedem Zugriff auf Besitz bzw. Freigabe geprüft. Dateien in einer Notiz folgen der Notiz, Dateien in einem Ordner dem Ordner. |
| Ordner-Entzug | Nach `unshare-folder` verliert der Empfänger den Zugriff auf Notizen und Dateien im Ordner, auch auf die selbst angelegten. Die Startseite zeigt diese Inhalte nicht mehr. Der Eigentümer behält Zugriff. |
| Ordner löschen | Nur der Eigentümer. Freigaben werden mitgelöscht, Notizen und Dateien bleiben erhalten, ohne Ordner. |
| Upload-Zuordnung | `note_id` und `folder_id` werden beide geprüft. Ohne Ordner übernimmt die Datei den Ordner der Notiz. Passen beide nicht zusammen, gibt es 400. |
| Stored XSS | Notiz-Inhalte werden mit `nh3` bereinigt (keine Skripte, Event-Handler, `javascript:`-Links, `url()` oder `expression()`). |
| Datei-Vorschau | Inline nur für Bilder und PDF (Allowlist), sonst Download. Strenge CSP und `X-Content-Type-Options: nosniff`. SVG gilt als nicht inline-fähig. |
| Login-Schutz | Sperre nach 5 Fehlversuchen pro IP und Benutzername in 15 Minuten, zusätzlich 30 pro IP. Gesperrte Einträge werden nie verdrängt. Überlange Benutzernamen (über 64 Zeichen) werden nicht gespeichert und nicht zurückgegeben. Sie zählen nur gegen die IP-Grenze. Eine bereits gesperrte IP bekommt sofort die Sperrmeldung. |
| Fetch ohne Session | Anfragen aus JavaScript ohne Session erhalten 401 statt einer Weiterleitung zum Login. |
| Security-Header | `X-Frame-Options: SAMEORIGIN`, `nosniff` und Cookie-Flags global. HSTS bei HTTPS. |
| Registrierungs-Limit | 5 Kontoanlagen pro IP und Stunde. `ALLOW_REGISTRATION=0` schaltet `/register` ab (404). |
| Sessions | Jede Session trägt die Session-Version des Kontos. `manage.py reset-password` erhöht sie, alte Sessions sind danach ungültig. |
| Logout | Nur `POST` mit CSRF-Token. Ein `GET /logout` von einer fremden Seite meldet nicht ab. |
| Ordner-Stil | `color` nur als `#RRGGBB`, `icon` als Text bis 32 Bytes ohne Steuerzeichen. Sonst HTTP 400. |
| Eingabelängen | Passwort maximal 128 Zeichen (Setup, Registrierung, Login, CLI). Benutzername maximal 64 Zeichen (Setup, Registrierung, Login, CLI). |
| Upload-Limit | Maximal 25 MB pro Anfrage, auch für Avatare und Hintergründe. |
| Konfiguration | `SECRET_KEY` ist Pflicht. Ohne Wert startet die App nicht. Keine Fallback-Secrets im Code. |
| `.env` | `app.py`, `manage.py` und `run_waitress.py` laden eine `.env` neben `app.py`. Eine gesetzte Umgebungsvariable hat Vorrang. |
| Abhängigkeiten | `requirements.txt` ist auf getestete Versionen gepinnt. |
| Repository | Entfernt: `db.py` (ungenutzter Code mit Default-Zugangsdaten), `config.py` (Netzwerkpfad, Fallback-Secret), Nutzerdaten unter `instance/`. |
| HTTPS | Optional über `SSL_CERT`/`SSL_KEY` (cheroot). Gesetztes Zertifikat aktiviert Secure-Cookies und HSTS automatisch. Standard bleibt HTTP auf `127.0.0.1`. |

**Hinweis:** Die Git-Historie enthält ältere Stände mit Default-Zugangsdaten. Wer diese Geheimnisse einmal im Repo hatte, sollte sie rotieren.

**Bekannte Einschränkungen:**
* Login- und Registrierungs-Sperre wirken nur innerhalb eines Prozesses. Bei mehreren Workern oder einem Neustart werden sie nicht geteilt bzw. zurückgesetzt.
* Der Throttle ist fail-open: Ist der Speicher voll und alles gesperrt, gelten neue Schlüssel als nicht gesperrt.
* Ein Login-Request mit überlangem Benutzernamen wird vollständig eingelesen, bevor er abgelehnt wird (bis zur Upload-Obergrenze von rund 26 MB). Gespeichert wird dabei nichts.
* Es gibt kein Speicherkontingent pro Benutzer. Ein angemeldetes Konto kann viele Dateien bis zum Limit pro Anfrage hochladen. Bei offener Registrierung `ALLOW_REGISTRATION=0` setzen.
* Passwörter mit mehr als 128 Zeichen, die vor dieser Version gesetzt wurden, funktionieren nicht mehr. Sie müssen per `manage.py reset-password` neu gesetzt werden.
* Nach dem Update werden bestehende Sessions einmal abgemeldet.
* Avatare und Hintergründe (`/avatar/`, `/bg-image/`) sind für jeden eingeloggten Benutzer lesbar.
* Das Nur-Lese-Verhalten des Editors ist serverseitig getestet, nicht in einem Browser.

---

## 🗂️ Projektstruktur

```text
SecretVault/
├── app.py                  # Flask-App, .env-Laden, Konfiguration, CSRF, Security-Header, Blueprints
├── database.py             # SQLite-Verbindung, Schema, Passwort-Regeln, Sanitizer, Throttle, Rechteprüfung
├── manage.py               # Kommandozeile: Konto anlegen, Passwort-Reset
├── run_waitress.py         # Startskript: Waitress (HTTP) oder HTTPS über cheroot
├── requirements.txt        # Abhängigkeiten, gepinnt
├── test_security.py        # Sicherheitstests (läuft ohne externe Dateien)
├── routes/
│   ├── auth.py             # /setup, /login, /register, /forgot-password (Hinweis), /logout (POST)
│   ├── files.py            # Profil, Avatar, Hintergrund/Blur, Datei-Upload und -Vorschau
│   └── notes.py            # Dashboard, Ordner und Freigaben, Notizen und Editor
├── templates/
│   └── dashboard.html      # Hauptoberfläche (einziges gerendertes Template; Auth-Seiten liegen als Strings in routes/)
├── instance/               # Laufzeitdaten (nicht im Repo)
└── uploads/                # Avatare, Hintergründe, Dateien (nicht im Repo)
```

---

## 🚀 Installation & Start

### 1. Repository klonen
```bash
git clone https://github.com/Zaissz/SecretVault.git
cd SecretVault
```

### 2. Virtuelle Umgebung und Abhängigkeiten
```bash
python -m venv .venv
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
```

### 3. SECRET_KEY setzen (Pflicht)
Ohne `SECRET_KEY` startet die Anwendung nicht. Ein langer, zufälliger Wert reicht. Am einfachsten in einer `.env` neben `app.py` ablegen:
```bash
echo "SECRET_KEY=$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" > .env
```
Alternativ als Umgebungsvariable setzen. Die `.env` steht in `.gitignore` und wird nie committet.

### 4. Starten
Über **Waitress** (Standard, HTTP):
```bash
python run_waitress.py
```
Oder direkt über Flask:
```bash
python app.py
```

Dann **`http://127.0.0.1:5000`** öffnen. Beim ersten Aufruf erscheint die Ersteinrichtung für das Admin-Konto.

### Konten verwalten
```bash
python manage.py create-user <benutzername>     # Konto anlegen, Passwort wird abgefragt
python manage.py reset-password <benutzername>  # Passwort neu setzen, alte Sessions werden ungültig
```

---

## ⚙️ Umgebungsvariablen

| Variable | Standard | Beschreibung |
| :--- | :--- | :--- |
| `SECRET_KEY` | *keiner (Pflicht)* | Geheimer Schlüssel für Sessions. Ohne Wert startet die App nicht. |
| `USE_HTTPS` | `0` | Auf `1` setzen, wenn die Seite über HTTPS läuft (z. B. hinter einem Reverse Proxy). Aktiviert Secure-Cookies und HSTS. Mit `SSL_CERT` und `SSL_KEY` automatisch aktiv. |
| `SSL_CERT` | *leer* | Pfad zur Zertifikatsdatei (PEM). Zusammen mit `SSL_KEY` startet der Server mit HTTPS. |
| `SSL_KEY` | *leer* | Pfad zum privaten Schlüssel (PEM). |
| `ALLOW_REGISTRATION` | `1` | Auf `0` setzen, um die Selbstregistrierung abzuschalten. Konten werden dann nur per CLI angelegt. |
| `TRUST_PROXY` | `0` | Auf `1` setzen, nur mit eigenem Reverse Proxy davor. Wertet `X-Forwarded-*` aus. Sonst kann jeder Client per `X-Forwarded-For` die Login-Sperre umgehen. |
| `HOST` | `127.0.0.1` | Bind-Adresse. Für Zugriff aus dem Netz `0.0.0.0` setzen. |
| `PORT` | `5000` | Port des Servers. |
| `WAITRESS_THREADS` | `4` | Anzahl Threads für Waitress bzw. cheroot. |

### HTTPS mit selbstsigniertem Zertifikat (Heimnetz/Test)

```bash
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout certs/key.pem -out certs/cert.pem

export SSL_CERT=certs/cert.pem SSL_KEY=certs/key.pem
python run_waitress.py     # läuft dann auf https://127.0.0.1:5000
```

Der Browser zeigt eine Zertifikatswarnung, weil das Zertifikat nicht von einer öffentlichen CA stammt. Für den Produktivbetrieb eine öffentliche Domain mit echtem Zertifikat verwenden, z. B. Let's Encrypt über Caddy oder nginx als Reverse Proxy. Dann `run_waitress.py` ohne `SSL_CERT`/`SSL_KEY` starten und `USE_HTTPS=1` setzen.

---

## 🧪 Tests
```bash
SECRET_KEY=test-key-123 python test_security.py
```

Der Test legt eine temporäre Datenbank und temporäre Upload-Ordner an und räumt sie auch bei Fehlern auf. Das echte `vault.db` bleibt unberührt. Er prüft u. a. Zugriffsrechte, Ordner-Entzug, Nur-Lese-Editor, Login-Sperren, `.env`-Laden in `app.py` und `manage.py` sowie die HTTPS-Konfiguration.

---

## 🛠️ Tech-Stack

* **Backend:** Python 3, Flask 3.1, Flask-WTF, Werkzeug, nh3 (HTML-Sanitizer), python-dotenv, Waitress, cheroot (nur für HTTPS)
* **Datenbank:** SQLite (`vault.db`)
* **Frontend:** HTML5, CSS-Theming über Variablen und HSL, Vanilla JavaScript
