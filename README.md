# 🔐 SecretVault

**SecretVault** ist eine moderne, selbst gehostete Web-Anwendung für verschlüsselt geschützte Notizen, Ordnerverwaltung und Datei-Uploads – gestaltet in einem modernen Stil mit dynamischem Dark/Light-Theme und anpassbaren Akzent- und Pastellfarben.

---

## ✨ Features

* **Sichere Authentifizierung & Ersteinrichtung**
  * Automatisches `/setup` beim allerersten Start zum Anlegen des Administrator-Accounts (wird danach automatisch gesperrt).
  * Registrierung, Login und Logout mit Passwort-Komplexitätsprüfung (mind. 10 Zeichen, Groß-/Kleinbuchstaben, Zahl, Sonderzeichen) und `scrypt`/`pbkdf2`-Hashing.
  * Passwort-Zurücksetzen nur über die Kommandozeile (`manage.py reset-password`), nicht über das Web.
  * Login-Sperre nach 5 Fehlversuchen innerhalb von 15 Minuten (prozessintern, wird beim Neustart zurückgesetzt).
  * Durchgängiger CSRF-Schutz (`Flask-WTF`), `HttpOnly`- und `SameSite=Lax`-Session-Cookies.
* **Ordner- & Berechtigungssystem**
  * Eigene Ordner anlegen, farblich einfärben und mit Emojis/Icons versehen.
  * Ordner mit anderen Benutzern teilen – wahlweise mit **Nur-Einsicht (`read`)** oder **vollem Schreibzugriff (`edit`)**.
  * Zugriff auf Notizen, Dateien und Ordner wird serverseitig geprüft (Besitzer bzw. Freigabe).
* **Notizen & Vollbild-Dokument-Editor**
  * Detail- und Kachelansicht im Dashboard inklusive Live-Suchfilter und rechter Schnellvorschau.
  * Vollbild-Editor mit Formatierungsleiste (Überschriften, Fett/Kursiv/Unterstrichen/Durchgestrichen, Listen, Ausrichtung, Text- & Hervorhebungsfarben, Rückgängig/Wiederholen), Größenumschalter (`Kompakt`, `Breit`, `Vollbild`) und Live-Wort-/Zeichenzähler.
  * Notiz-Inhalte werden beim Speichern serverseitig bereinigt (Allowlist für Tags und Styles).
* **Datei-Management & Vorschau**
  * Dateien direkt an Notizen anhängen oder in Ordner hochladen (bis 25 MB).
  * Integrierte Direktvorschau für Bilder, PDFs und Text-/Code-Dateien sowie Download-Funktion.
  * HTML- und SVG-Dateien werden nicht inline angezeigt. Vorschauen laufen mit strenger Content-Security-Policy und `nosniff`.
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
| Zugriffskontrolle | Notizen, Dateien und Ordner (inkl. `dashboard?folder=`) werden auf Besitz bzw. Freigabe geprüft (behebt IDOR). |
| Stored XSS | Notiz-Inhalte werden beim Speichern bereinigt, bevor sie gerendert werden. |
| Datei-Vorschau | HTML/SVG nicht inline. Strenge CSP und `X-Content-Type-Options: nosniff`. |
| Security-Header | `X-Frame-Options: SAMEORIGIN`, `nosniff` und Cookie-Flags global gesetzt. |
| Login-Schutz | Sperre nach 5 Fehlversuchen in 15 Minuten. |
| Upload-Limit | Maximal 25 MB pro Anfrage, auch für Avatare und Hintergründe. |
| Konfiguration | `SECRET_KEY` ist Pflicht. Ohne Wert startet die App nicht. Keine Fallback-Secrets im Code. |
| Repository | Entfernt: `db.py` (ungenutzter Code mit Default-Zugangsdaten), `config.py` (Netzwerkpfad, Fallback-Secret), Nutzerdaten unter `instance/`. |
| Passwort-Regeln | Einheitlich mind. 10 Zeichen mit Groß-/Kleinbuchstaben, Zahl und Sonderzeichen. |

**Hinweis:** Die Git-Historie enthält ältere Stände mit Default-Zugangsdaten. Wer diese Geheimnisse einmal im Repo hatte, sollte sie rotieren.

**Bekannte Einschränkungen:**
* Die Login-Sperre wirkt nur innerhalb eines Prozesses. Bei mehreren Workern oder Neustarts wird sie nicht geteilt bzw. zurückgesetzt.
* Avatare und Hintergründe (`/avatar/`, `/bg-image/`) sind für jeden eingeloggten Benutzer lesbar.
* Das Template `note_editor.html` nutzt noch `| safe`. Es wird von keiner Route verwendet.

---

## 🗂️ Projektstruktur

```text
Secret_Vault/
├── app.py                  # Flask-App, Konfiguration, CSRF-Schutz, Security-Header & Blueprint-Registrierung
├── database.py             # SQLite-Verbindung, Schema, Passwort-Regeln, Sanitizer, Login-Sperre
├── manage.py               # Kommandozeilen-Verwaltung (z. B. Passwort-Reset)
├── run_waitress.py         # Produktionsserver-Startskript (Waitress)
├── test_sv.py              # Testskript
├── routes/
│   ├── auth.py             # /setup, /login, /register, /forgot-password (Hinweis), /logout
│   ├── files.py            # Profil, Avatar, Hintergrundbild/Blur, Datei-Uploads & -Vorschau
│   └── notes.py            # Dashboard, Ordner-Sharing, Notizen & Vollbild-Editor
├── templates/
│   └── dashboard.html      # Hauptoberfläche im Explorer-Stil (und weitere Templates)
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
Über **Waitress** (empfohlen):
```bash
python run_waitress.py
```
Oder direkt über Flask:
```bash
python app.py
```

Danach im Browser **`http://127.0.0.1:5000`** öffnen. Beim ersten Aufruf erscheint automatisch die Ersteinrichtung zum Anlegen des Admin-Kontos.

### Passwort zurücksetzen
```bash
python manage.py reset-password <benutzername>
```

---

## ⚙️ Umgebungsvariablen

| Variable | Standard | Beschreibung |
| :--- | :--- | :--- |
| `SECRET_KEY` | *keiner (Pflicht)* | Geheimer Schlüssel für Flask-Sessions. Muss gesetzt sein, sonst startet die App nicht. |
| `USE_HTTPS` | `0` | Auf `1` setzen, wenn SecretVault hinter einem HTTPS-Reverse-Proxy läuft (`SESSION_COOKIE_SECURE`) |

---

## 🧪 Tests
```bash
SECRET_KEY=test-key-123 python test_sv.py
```

---

## 🛠️ Tech-Stack

* **Backend:** Python 3, Flask, Flask-WTF, Werkzeug, Waitress
* **Datenbank:** SQLite (`vault.db`)
* **Frontend:** HTML5, dynamisches CSS-Theming (CSS Variables & HSL), Vanilla JavaScript
