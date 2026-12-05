"""Verwaltung von SecretVault ueber die Kommandozeile.

Beispiel:
    python manage.py reset-password <benutzername>
    python manage.py create-user <benutzername>
"""
import getpass
import sys

from werkzeug.security import generate_password_hash

from database import (
    MAX_PASSWORD_LENGTH,
    MAX_USERNAME_LENGTH,
    MIN_USERNAME_LENGTH,
    get_db,
    init_db,
    password_valid,
)


def _prompt_new_password() -> str | None:
    """Fragt Passwort und Wiederholung ab. Gibt None zurueck, wenn es nicht gilt (Grund wird ausgegeben)."""
    pw = getpass.getpass("Neues Passwort: ")
    if getpass.getpass("Passwort wiederholen: ") != pw:
        print("Die Passwoerter stimmen nicht ueberein.", file=sys.stderr)
        return None
    if len(pw) > MAX_PASSWORD_LENGTH:
        print(f"Passwort ist zu lang (max. {MAX_PASSWORD_LENGTH} Zeichen).", file=sys.stderr)
        return None
    if not password_valid(pw):
        print(
            "Passwort erfuellt nicht die Anforderungen (min. 10 Zeichen, Gross-/Kleinbuchstabe, Zahl, Sonderzeichen).",
            file=sys.stderr,
        )
        return None
    return pw


def reset_password(username: str) -> int:
    init_db()
    db = get_db()
    user = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if not user:
        print(f"Kein Benutzer '{username}' gefunden.", file=sys.stderr)
        return 1

    pw = _prompt_new_password()
    if pw is None:
        return 1

    # session_version erhoehen: alle bestehenden Sessions dieses Kontos werden ungueltig.
    db.execute(
        "UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?",
        (generate_password_hash(pw), user["id"]),
    )
    db.commit()
    print(f"Passwort fuer '{username}' wurde zurueckgesetzt.")
    return 0


def create_user(username: str) -> int:
    """Legt ein Konto an. Bestehende Sessions werden nicht beruehrt."""
    username = username.strip()
    if len(username) < MIN_USERNAME_LENGTH:
        print(f"Der Benutzername muss mindestens {MIN_USERNAME_LENGTH} Zeichen lang sein.", file=sys.stderr)
        return 1
    if len(username) > MAX_USERNAME_LENGTH:
        print(f"Der Benutzername darf hoechstens {MAX_USERNAME_LENGTH} Zeichen lang sein.", file=sys.stderr)
        return 1
    init_db()
    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        print(f"Benutzer '{username}' existiert bereits.", file=sys.stderr)
        return 1

    pw = _prompt_new_password()
    if pw is None:
        return 1

    db.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'user')",
        (username, generate_password_hash(pw)),
    )
    db.commit()
    print(f"Benutzer '{username}' wurde angelegt.")
    return 0


if __name__ == "__main__":
    commands = {"reset-password": reset_password, "create-user": create_user}
    if len(sys.argv) != 3 or sys.argv[1] not in commands:
        print(
            "Verwendung: python manage.py reset-password <benutzername>\n"
            "            python manage.py create-user <benutzername>",
            file=sys.stderr,
        )
        sys.exit(2)
    from app import app  # noqa: F401  (stellt App-Kontext und DB-Pfad sicher)

    with app.app_context():
        sys.exit(commands[sys.argv[1]](sys.argv[2]))
