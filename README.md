# 🔐 SecretVault

**SecretVault** ist eine moderne, selbst gehostete Web-Anwendung für verschlüsselt geschützte Notizen, Ordnerverwaltung und Datei-Uploads – gestaltet in einem modernen Stil mit dynamischem Dark/Light-Theme und anpassbaren Akzent- und Pastellfarben.

---

## ✨ Features

* **Sichere Authentifizierung & Ersteinrichtung**
  * Automatisches `/setup` beim allerersten Start zum Anlegen des Administrator-Accounts (wird danach automatisch gesperrt).
  * Registrierung, Login, Passwort-Zurücksetzen und Logout mit Passwort-Komplexitätsprüfung (mind. 10 Zeichen, Groß-/Kleinbuchstaben, Zahl, Sonderzeichen) und `scrypt`/`pbkdf2`-Hashing.
  * Durchgängiger CSRF-Schutz (`Flask-WTF`) und sichere Session-Cookies.
* **Ordner- & Berechtigungssystem**
  * Eigene Ordner anlegen, farblich einfärben und mit Emojis/Icons versehen.
  * Ordner mit anderen Benutzern teilen – wahlweise mit **Nur-Einsicht (`read`)** oder **vollem Schreibzugriff (`edit`)**.
* **Notizen & Vollbild-Dokument-Editor**
  * Detail- und Kachelansicht im Dashboard inklusive Live-Suchfilter und rechter Schnellvorschau.
  * Vollbild-Editor mit Formatierungsleiste (Überschriften, Fett/Kursiv/Unterstrichen/Durchgestrichen, Listen, Ausrichtung, Text- & Hervorhebungsfarben, Rückgängig/Wiederholen), Größenumschalter (`Kompakt`, `Breit`, `Vollbild`) und Live-Wort-/Zeichenzähler.
* **Datei-Management & Vorschau**
  * Dateien direkt an Notizen anhängen oder in Ordner hochladen (bis 25 MB).
  * Integrierte Direktvorschau für Bilder, PDFs und Text-/Code-Dateien sowie Download-Funktion.
* **Personalisierbares UI & Theming**
  * **Dark Mode** und **Light Mode**.
  * Frei einstellbarer **HSL-Farbton**, **Sättigung** und **Helligkeit / Pastell-Regler** inklusive Schnell-Presets.
  * Eigenes Profilbild sowie individuelles Hintergrundbild mit einstellbarem **Blur-Effekt**.

---

## 🗂️ Projektstruktur

```text
Secret_Vault/
├── app.py                  # Flask-App, Konfiguration, CSRF-Schutz & Blueprint-Registrierung
├── database.py             # SQLite-Verbindung, Schema-Initialisierung & Hilfsfunktionen
├── run_waitress.py         # Produktionsserver-Startskript (Waitress)
├── routes/
│   ├── auth.py             # /setup, /login, /register, /forgot-password, /logout
│   ├── files.py            # Profil, Avatar, Hintergrundbild/Blur & Datei-Uploads/-Vorschau
│   └── notes.py            # Dashboard, Ordner-Sharing, Notizen & Vollbild-Editor
├── templates/
│   └── dashboard.html      # Hauptoberfläche im Explorer-Stil
└── uploads/                # Lokale Uploads (Avatare, Hintergründe, Dateien – via .gitignore ausgeschlossen)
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

pip install flask flask-wtf werkzeug waitress
```

### 3. Anwendung starten
Über **Waitress** (empfohlen):
```bash
python run_waitress.py
```
Oder direkt über Flask:
```bash
python app.py
```

Danach im Browser **`http://127.0.0.1:5000`** öffnen. Beim ersten Aufruf erscheint automatisch die Ersteinrichtung zum Anlegen des Admin-Kontos.

---

## ⚙️ Umgebungsvariablen (optional)

| Variable | Standard | Beschreibung |
| :--- | :--- | :--- |
| `SECRET_KEY` | *zufällig generiert* | Fester geheimer Schlüssel für Flask-Sessions (empfohlen für den Dauerbetrieb) |
| `USE_HTTPS` | `0` | Auf `1` setzen, wenn SecretVault hinter einem HTTPS-Reverse-Proxy läuft (`SESSION_COOKIE_SECURE`) |

---

## 🛠️ Tech-Stack

* **Backend:** Python 3, Flask, Flask-WTF, Werkzeug, Waitress
* **Datenbank:** SQLite (`vault.db`)
* **Frontend:** HTML5, dynamisches CSS-Theming (CSS Variables & HSL), Vanilla JavaScript