# 🔐 SecretVault

**SecretVault** ist eine moderne, selbst gehostete Web-Anwendung für verschlüsselt geschützte Notizen, Ordnerverwaltung und Datei-Uploads – gestaltet in einem modernen Stil mit dynamischem Dark/Light-Theme und anpassbaren Akzent- und Pastellfarben.

---

## ✨ Features

* **Sichere Authentifizierung & Ersteinrichtung**
  * Automatisches `/setup` beim allerersten Start zum Anlegen des Administrator-Accounts (wird danach automatisch gesperrt).
  * Registrierung, Login und Logout mit Passwort-Komplexitätsprüfung (10–128 Zeichen, Groß-/Kleinbuchstaben, Zahl, Sonderzeichen) und `scrypt`/`pbkdf2`-Hashing.
  * Passwort-Zurücksetzen nur über die Kommandozeile (`manage.py reset-password`), nicht über das Web.
  * Login-Sperre nach 5 Fehlversuchen innerhalb von 15 Minuten pro IP und Benutzername, zusätzlich 30 Fehlversuche pro IP (prozessintern, thread-sicher, Speicher begrenzt; wird beim Neustart zurückgesetzt).
  * Registrierung pro IP auf 5 Konten pro Stunde begrenzt; sie lässt sich mit `ALLOW_REGISTRATION=0` ganz abschalten.
  * Durchgängiger CSRF-Schutz (`Flask-WTF`), `HttpOnly`- und `SameSite=Lax`-Session-Cookies.
* **Ordner- & Berechtigungssystem**
  * Eigene Ordner anlegen, farblich einfärben und mit Emojis/Icons versehen.
  * Ordner mit anderen Benutzern teilen – wahlweise mit **Nur-Einsicht (`read`)** oder **vollem Schreibzugriff (`edit`)**.
  * Zugriff auf Notizen, Dateien und Ordner wird serverseitig geprüft (Besitzer bzw. Freigabe).
* **Notizen & Vollbild-Dokument-Editor**
  * Detail- und Kachelansicht im Dashboard inklusive Live-Suchfilter und rechter Schnellvorschau.
  * Vollbild-Editor mit Formatierungsleiste (Überschriften, Fett/Kursiv/Unterstrichen/Durchgestrichen, Listen, Ausrichtung, Text- & Hervorhebungsfarben, Rückgängig/Wiederholen), Größenumschalter (`Kompakt`, `Breit`, `Vollbild`) und Live-Wort-/Zeichenzähler.
  * Notiz-Inhalte werden beim Speichern serverseitig mit `nh3` bereinigt (Allowlist für Tags, Attribute und Inline-Style-Eigenschaften).
* **Datei-Management & Vorschau**
  * Dateien direkt an Notizen anhängen oder in Ordner hochladen (bis 25 MB).
  * Integrierte Direktvorschau für Bilder (PNG, JPG, GIF, WebP) und PDFs sowie Download-Funktion.
  * Inline-Vorschau nur für diese Allowlist-Typen, mit strenger Content-Security-Policy und `nosniff`. Alle anderen Dateien (u. a. HTML, SVG, XML, JS, Text/Code) werden nur als Download ausgeliefert.
* **Personalisierbares UI & Theming**
  * **Dark Mode** und **Light Mode**.
  * Frei einstellbarer **HSL-Farbton**, **Sättigung** und **Helligkeit / Pastell-Regler** inklusive Schnell-Presets.
  * Eigenes Profilbild sowie individuelles Hintergrundbild mit einstellbarem **Blur-Effekt**.

---

## 🛡️ Sicherheit

Dieser Stand enthält eine Sicherheitsüberarbeitung. Die wichtigsten Änderungen:

| Bereich | Änderung |
| :--- | :--- |
| Passwort-Reset | Kein Reset mehr über `/forgot-password`. Nur noch per CLI durch den Betreiber. |
| Zugriffskontrolle | Notizen, Dateien und Ordner (inkl. `dashboard?folder=`) werden auf Besitz bzw. Freigabe geprüft (behebt IDOR). Ordner löschen ist nur dem Besitzer erlaubt; Freigaben werden mitgelöscht, Notizen und Dateien bleiben erhalten. Beim Löschen einer Notiz bleiben ihre Anhänge im Ordner erreichbar. |
| Upload-Zuordnung | Beim Hochladen werden `note_id` und `folder_id` beide geprüft, nicht nur eine. |
| Stored XSS | Notiz-Inhalte werden beim Speichern mit `nh3` bereinigt (keine Skripte, Event-Handler, `javascript:`-Links, `url()` oder `expression()` in Styles). |
| Datei-Vorschau | Inline nur für Bilder und PDF (Allowlist), sonst Download. Strenge CSP und `X-Content-Type-Options: nosniff`. |
| Security-Header | `X-Frame-Options: SAMEORIGIN`, `nosniff` und Cookie-Flags global gesetzt. HSTS bei `USE_HTTPS=1`. |
| Login-Schutz | Sperre nach 5 Fehlversuchen pro IP und Benutzername in 15 Minuten, dazu 30 pro IP. Gesperrte Einträge werden nie verdrängt. Ist der Speicher voll und alles gesperrt, gelten neue Schlüssel als nicht gesperrt (fail-open). `X-Forwarded-For` wird nur mit `TRUST_PROXY=1` ausgewertet. |
| Registrierungs-Limit | 5 Kontoanlagen pro IP und Stunde. `ALLOW_REGISTRATION=0` schaltet `/register` ab (404). |
| Sessions | Jede Session trägt die Session-Version des Kontos. `manage.py reset-password` erhöht sie, alte Sessions sind danach ungültig. |
| Logout | Nur noch `POST` mit CSRF-Token. Ein `GET /logout` (etwa aus einer fremden Seite) meldet nicht mehr ab. |
| Ordner-Stil | `color` nur als `#RRGGBB`, `icon` als Text bis 32 Bytes ohne Steuerzeichen. Sonst HTTP 400. |
| Passwort-Länge | Maximal 128 Zeichen bei Setup, Registrierung, Login und CLI-Reset. |
| Upload-Limit | Maximal 25 MB pro Anfrage, auch für Avatare und Hintergründe. |
| Konfiguration | `SECRET_KEY` ist Pflicht. Ohne Wert startet die App nicht. Keine Fallback-Secrets im Code. |
| Repository | Entfernt: `db.py` (ungenutzter Code mit Default-Zugangsdaten), `config.py` (Netzwerkpfad, Fallback-Secret), Nutzerdaten unter `instance/`. |
| Passwort-Regeln | Einheitlich 10–128 Zeichen mit Groß-/Kleinbuchstaben, Zahl und Sonderzeichen. |
| HTTPS | Optional direkt über `SSL_CERT`/`SSL_KEY` (cheroot). Gesetztes Zertifikat aktiviert Secure-Cookies und HSTS automatisch, `USE_HTTPS=1` ist dann nicht nötig. Standard bleibt HTTP auf `127.0.0.1`. |

**Hinweis:** Die Git-Historie enthält ältere Stände mit Default-Zugangsdaten. Wer diese Geheimnisse einmal im Repo hatte, sollte sie rotieren.

**Bekannte Einschränkungen:**
* Die Login- und Registrierungs-Sperre wirkt nur innerhalb eines Prozesses. Bei mehreren Workern oder Neustarts wird sie nicht geteilt bzw. zurückgesetzt.
* Es gibt kein Kontingent pro Benutzer für Speicherplatz. Ein angemeldetes Konto kann bis zum Upload-Limit pro Anfrage viele Dateien hochladen. Bei offener Registrierung sollte `ALLOW_REGISTRATION=0` gesetzt werden.
* Nach dem Update werden bestehende Sessions einmal abgemeldet (die Session-Version fehlt in alten Cookies).
* Passwörter mit mehr als 128 Zeichen, die vor dieser Änderung gesetzt wurden, funktionieren nicht mehr. Sie müssen per `manage.py reset-password` neu gesetzt werden.
* Das Setup (`/setup`) läuft nur ohne Benutzer und wurde nicht separat getestet; es nutzt dieselbe Passwortprüfung wie die Registrierung.
* Avatare und Hintergründe (`/avatar/`, `/bg-image/`) sind für jeden eingeloggten Benutzer lesbar.

---

## 🗂️ Projektstruktur

```text
SecretVault/
├── app.py                  # Flask-App, Konfiguration, CSRF-Schutz, Security-Header & Blueprint-Registrierung
├── database.py             # SQLite-Verbindung, Schema, Passwort-Regeln, Sanitizer, Rate-Limits (Throttle), Session-Prüfung
├── manage.py               # Kommandozeilen-Verwaltung (Konto anlegen, Passwort-Reset)
├── run_waitress.py         # Startskript: Waitress (Standard) oder HTTPS über cheroot
├── test_security.py        # Sicherheitstests
├── test_sv.py              # Testskript
├── routes/
│   ├── auth.py             # /setup, /login, /register, /forgot-password (Hinweis), /logout (POST)
│   ├── files.py            # Profil, Avatar, Hintergrundbild/Blur, Datei-Uploads & -Vorschau
│   └── notes.py            # Dashboard, Ordner-Sharing, Notizen & Vollbild-Editor
├── templates/
│   └── dashboard.html      # Hauptoberfläche im Explorer-Stil (einziges gerendertes Template; Auth-Seiten liegen als Strings in routes/)
└── uploads/                # Lokale Uploads (Avatare, Hintergründe, Dateien – nicht im Repo)
```

---

## 🚀 Installation & Start

### 1. Repository klonen
```bash
git clone https://github.com/Zaissz/SecretVault.git
cd SecretVault
```

### 2. Virtuelle Umgebung einrichten & Abhängigkeiten installieren
```bash
python -m venv .venv
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
```

### 3. SECRET_KEY setzen (Pflicht)
Ohne `SECRET_KEY` startet die Anwendung nicht. Ein langer, zufälliger Wert reicht:
```bash
# Linux / macOS:
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
# Windows (PowerShell):
$env:SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"
```

### 4. Anwendung starten
Über **Waitress** (Standard, HTTP):
```bash
python run_waitress.py
```
Oder direkt über Flask:
```bash
python app.py
```

Danach im Browser **`http://127.0.0.1:5000`** öffnen. Beim ersten Aufruf erscheint automatisch die Ersteinrichtung zum Anlegen des Admin-Kontos.

### Konten verwalten
```bash
python manage.py create-user <benutzername>     # legt ein Konto an (Passwort wird abgefragt)
python manage.py reset-password <benutzername>
```

---

## ⚙️ Umgebungsvariablen

| Variable | Standard | Beschreibung |
| :--- | :--- | :--- |
| `SECRET_KEY` | *keiner (Pflicht)* | Geheimer Schlüssel für Flask-Sessions. Muss gesetzt sein, sonst startet die App nicht. |
| `USE_HTTPS` | `0` | Auf `1` setzen, wenn die Seite über HTTPS läuft (z. B. hinter einem Reverse Proxy). Aktiviert Secure-Cookies und den HSTS-Header. Mit gesetztem `SSL_CERT` und `SSL_KEY` ist das automatisch aktiv. |
| `SSL_CERT` | *leer* | Pfad zur Zertifikatsdatei (PEM). Zusammen mit `SSL_KEY` startet der Server mit HTTPS. |
| `SSL_KEY` | *leer* | Pfad zum privaten Schlüssel (PEM) |
| `ALLOW_REGISTRATION` | `1` | Auf `0` setzen, um die Selbstregistrierung abzuschalten. Konten werden dann nur über die Kommandozeile angelegt. |
| `TRUST_PROXY` | `0` | Auf `1` setzen, nur wenn ein eigener Reverse Proxy davor steht. Wertet `X-Forwarded-*` aus. Sonst kann jeder Client per `X-Forwarded-For` die Login-Sperre umgehen. |
| `HOST` | `127.0.0.1` | Bind-Adresse. Für Zugriff aus dem Netz `0.0.0.0` setzen. |
| `PORT` | `5000` | Port des Servers |

### HTTPS mit selbstsigniertem Zertifikat (Heimnetz/Test)

```bash
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout certs/key.pem -out certs/cert.pem

export SSL_CERT=certs/cert.pem SSL_KEY=certs/key.pem USE_HTTPS=1
python run_waitress.py     # läuft dann auf https://127.0.0.1:5000
```

Der Browser zeigt eine Zertifikatswarnung, weil das Zertifikat nicht von einer öffentlichen CA stammt. Für den Produktivbetrieb mit öffentlicher Domain ein echtes Zertifikat verwenden (z. B. Let's Encrypt über Caddy oder nginx als Reverse-Proxy). Dann `run_waitress.py` ohne `SSL_CERT`/`SSL_KEY` starten und `USE_HTTPS=1` setzen.

---

## 🧪 Tests
```bash
SECRET_KEY=test-key-123 python test_security.py
SECRET_KEY=test-key-123 python test_sv.py
```

---

## 🛠️ Tech-Stack

* **Backend:** Python 3, Flask, Flask-WTF, Werkzeug, nh3 (HTML-Sanitizer), Waitress, cheroot (nur für HTTPS)
* **Datenbank:** SQLite (`vault.db`)
* **Frontend:** HTML5, dynamisches CSS-Theming (CSS Variables & HSL), Vanilla JavaScript
