
from datetime import datetime
from pathlib import Path
import secrets
from flask import Blueprint, abort, redirect, request, send_from_directory, session, url_for
from werkzeug.utils import secure_filename
from database import (
    ALLOWED_AVATAR_EXTS,
    ALLOWED_BG_EXTS,
    AVATAR_DIR,
    BG_DIR,
    FILES_DIR,
    MAX_FILE_BYTES,
    format_size,
    can_edit,
    file_role,
    folder_role,
    get_db,
    login_required,
    note_role,
)

# Dateitypen, die im Browser aktiv werden koennen: nie inline ausliefern.
# Nur diese Typen werden inline angezeigt; alles andere erzwingt Download.
INLINE_PREVIEW_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf"}
PREVIEW_CSP = (
    "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; "
    "object-src 'self'; frame-ancestors 'self'"
)

files_bp = Blueprint("files", __name__)


def save_uploaded_file(upload, folder_id, note_id):
    if not upload or not upload.filename:
        return
    raw_bytes = upload.read(MAX_FILE_BYTES + 1)
    if not raw_bytes or len(raw_bytes) > MAX_FILE_BYTES:
        return
    safe_name = secure_filename(upload.filename) or "datei"
    ext = Path(safe_name).suffix.lower()
    FILES_DIR.mkdir(parents=True, exist_ok=True)
    stored_name = f"file_{secrets.token_hex(10)}{ext}"
    (FILES_DIR / stored_name).write_bytes(raw_bytes)
    db = get_db()
    db.execute(
        """
        INSERT INTO files (filename, stored_name, size_label, uploaded_by, uploaded_at, folder_id, note_id, owner_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            safe_name,
            stored_name,
            format_size(len(raw_bytes)),
            session.get("username", "user"),
            datetime.now().strftime("%d.%m.%Y %H:%M"),
            folder_id,
            note_id,
            session["user_id"],
        ),
    )
    db.commit()


@files_bp.route("/update-avatar", methods=["POST"])
@login_required
def update_avatar():
    file = request.files.get("avatar_file")
    if not file or not file.filename:
        return redirect(url_for("notes.dashboard"))

    safe_name = secure_filename(file.filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_AVATAR_EXTS:
        return redirect(url_for("notes.dashboard"))

    AVATAR_DIR.mkdir(parents=True, exist_ok=True)
    stored_name = f"user_{session['user_id']}_{secrets.token_hex(8)}{ext}"
    file.save(AVATAR_DIR / stored_name)

    db = get_db()
    old_row = db.execute("SELECT avatar FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    if old_row and old_row["avatar"]:
        (AVATAR_DIR / Path(old_row["avatar"]).name).unlink(missing_ok=True)

    db.execute("UPDATE users SET avatar = ? WHERE id = ?", (stored_name, session["user_id"]))
    db.commit()
    return redirect(url_for("notes.dashboard"))


@files_bp.route("/avatar/<path:filename>")
@login_required
def get_avatar(filename):
    safe_name = Path(secure_filename(filename)).name
    file_path = AVATAR_DIR / safe_name
    if not file_path.is_file():
        abort(404)
    return send_from_directory(AVATAR_DIR, safe_name)


@files_bp.route("/update-profile", methods=["POST"])
@login_required
def update_profile():
    first_name = request.form.get("first_name", "").strip()
    last_name = request.form.get("last_name", "").strip()
    email = request.form.get("email", "").strip()

    db = get_db()
    db.execute(
        "UPDATE users SET first_name = ?, last_name = ?, email = ? WHERE id = ?",
        (first_name, last_name, email, session["user_id"]),
    )
    db.commit()
    return redirect(url_for("notes.dashboard"))


@files_bp.route("/update-background", methods=["POST"])
@login_required
def update_background():
    db = get_db()
    try:
        bg_blur = max(0, min(100, int(request.form.get("bg_blur", 0))))
    except ValueError:
        bg_blur = 0

    if request.form.get("remove_bg") == "1":
        row = db.execute("SELECT bg_image FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        if row and row["bg_image"]:
            (BG_DIR / Path(row["bg_image"]).name).unlink(missing_ok=True)
        db.execute(
            "UPDATE users SET bg_image = NULL, bg_blur = ? WHERE id = ?",
            (bg_blur, session["user_id"]),
        )
        db.commit()
        return redirect(url_for("notes.dashboard"))

    file = request.files.get("bg_file")
    if file and file.filename:
        safe_name = secure_filename(file.filename)
        ext = Path(safe_name).suffix.lower()
        if ext in ALLOWED_BG_EXTS:
            BG_DIR.mkdir(parents=True, exist_ok=True)
            stored_name = f"bg_{session['user_id']}_{secrets.token_hex(8)}{ext}"
            file.save(BG_DIR / stored_name)
            row = db.execute("SELECT bg_image FROM users WHERE id = ?", (session["user_id"],)).fetchone()
            if row and row["bg_image"]:
                (BG_DIR / Path(row["bg_image"]).name).unlink(missing_ok=True)
            db.execute(
                "UPDATE users SET bg_image = ?, bg_blur = ? WHERE id = ?",
                (stored_name, bg_blur, session["user_id"]),
            )
            db.commit()
            return redirect(url_for("notes.dashboard"))

    db.execute("UPDATE users SET bg_blur = ? WHERE id = ?", (bg_blur, session["user_id"]))
    db.commit()
    return redirect(url_for("notes.dashboard"))


@files_bp.route("/bg-image/<path:filename>")
@login_required
def get_bg_image(filename):
    safe_name = Path(secure_filename(filename)).name
    file_path = BG_DIR / safe_name
    if not file_path.is_file():
        abort(404)
    return send_from_directory(BG_DIR, safe_name)


@files_bp.route("/upload-file", methods=["POST"])
@login_required
def upload_file():
    folder_raw = request.form.get("folder_id", "").strip()
    note_raw = request.form.get("note_id", "").strip()
    folder_id = int(folder_raw) if folder_raw.isdigit() else None
    note_id = int(note_raw) if note_raw.isdigit() else None
    db = get_db()
    # Beide Referenzen werden geprueft, nicht nur eine (sonst kann ein fremder
    # folder_id mitgesendet werden, wenn ein gueltiges note_id dabei ist).
    uid = session["user_id"]
    if folder_id is not None and not can_edit(folder_role(db, folder_id, uid)):
        abort(403)
    if note_id is not None:
        if not can_edit(note_role(db, note_id, uid)):
            abort(403)
        note_row = db.execute("SELECT folder_id FROM notes WHERE id = ?", (note_id,)).fetchone()
        note_folder = note_row["folder_id"]
        if folder_id is None:
            # Ohne Ordnerangabe landet die Datei im Ordner der Notiz, sonst taucht sie dort nie auf.
            folder_id = note_folder
            if folder_id is not None and not can_edit(folder_role(db, folder_id, uid)):
                abort(403)
        elif folder_id != note_folder:
            abort(400, description="Die Notiz gehört nicht zum gewählten Ordner.")
    save_uploaded_file(request.files.get("file"), folder_id, note_id)
    return redirect(url_for("notes.dashboard", folder=folder_id) if folder_id else url_for("notes.dashboard"))


@files_bp.route("/download-file/<int:file_id>")
@login_required
def download_file(file_id):
    db = get_db()
    if file_role(db, file_id, session["user_id"]) is None:
        abort(404)
    row = db.execute("SELECT filename, stored_name FROM files WHERE id = ?", (file_id,)).fetchone()
    if not row:
        abort(404)
    path = FILES_DIR / Path(row["stored_name"]).name
    if not path.is_file():
        abort(404)
    return send_from_directory(FILES_DIR, path.name, as_attachment=True, download_name=row["filename"])


@files_bp.route("/preview-file/<int:file_id>")
@login_required
def preview_file(file_id):
    db = get_db()
    if file_role(db, file_id, session["user_id"]) is None:
        abort(404)
    row = db.execute("SELECT filename, stored_name FROM files WHERE id = ?", (file_id,)).fetchone()
    if not row:
        abort(404)
    path = FILES_DIR / Path(row["stored_name"]).name
    if not path.is_file():
        abort(404)
    # Inline nur fuer Allowlist-Typen (Original- und Speichername). Alles andere
    # (HTML, SVG, XML, JS, unbekannte Typen) wird als Download ausgeliefert.
    inline_ok = (
        Path(row["filename"]).suffix.lower() in INLINE_PREVIEW_EXTS
        and Path(path.name).suffix.lower() in INLINE_PREVIEW_EXTS
    )
    if inline_ok:
        response = send_from_directory(FILES_DIR, path.name, as_attachment=False)
        response.headers["Content-Security-Policy"] = PREVIEW_CSP
    else:
        response = send_from_directory(
            FILES_DIR, path.name, as_attachment=True, download_name=row["filename"]
        )
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@files_bp.route("/delete-file/<int:file_id>", methods=["POST"])
@login_required
def delete_file(file_id):
    folder_raw = request.form.get("folder_id", "").strip()
    folder_id = int(folder_raw) if folder_raw.isdigit() else None
    db = get_db()
    if not can_edit(file_role(db, file_id, session["user_id"])):
        abort(404)
    row = db.execute("SELECT stored_name FROM files WHERE id = ?", (file_id,)).fetchone()
    if row:
        (FILES_DIR / Path(row["stored_name"]).name).unlink(missing_ok=True)
        db.execute("DELETE FROM files WHERE id = ?", (file_id,))
        db.commit()
    return redirect(url_for("notes.dashboard", folder=folder_id) if folder_id else url_for("notes.dashboard"))