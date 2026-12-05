"""Verwaltung von SecretVault ueber die Kommandozeile.

Beispiel:
    python manage.py reset-password <benutzername>
"""
import getpass
import sys

from werkzeug.security import generate_password_hash

from database import MAX_PASSWORD_LENGTH, get_db, init_db, password_valid


def reset_password(username: str) -> int:
    init_db()
    db = get_db()
    user = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if not user:
        print(f"Kein Benutzer '{username}' gefunden.", file=sys.stderr)
        return 1

    pw = getpass.getpass("Neues Passwort: ")
    if getpass.getpass("Passwort wiederholen: ") != pw:
        print("Die Passwoerter stimmen nicht ueberein.", file=sys.stderr)
        return 1
    if len(pw) > MAX_PASSWORD_LENGTH:
        print(f"Passwort ist zu lang (max. {MAX_PASSWORD_LENGTH} Zeichen).", file=sys.stderr)
        return 1
    if not password_valid(pw):
        print(
            "Passwort erfuellt nicht die Anforderungen (min. 10 Zeichen, Gross-/Kleinbuchstabe, Zahl, Sonderzeichen).",
            file=sys.stderr,
        )
        return 1

    # session_version erhoehen: alle bestehenden Sessions dieses Kontos werden ungueltig.
    db.execute(
        "UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?",
        (generate_password_hash(pw), user["id"]),
    )
    db.commit()
    print(f"Passwort fuer '{username}' wurde zurueckgesetzt.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "reset-password":
        print("Verwendung: python manage.py reset-password <benutzername>", file=sys.stderr)
        sys.exit(2)
    from app import app  # noqa: F401  (stellt App-Kontext und DB-Pfad sicher)

    with app.app_context():
        sys.exit(reset_password(sys.argv[2]))
