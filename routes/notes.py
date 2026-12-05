import re
from datetime import datetime
from flask import Blueprint, abort, redirect, render_template, render_template_string, request, session, url_for
from flask_wtf.csrf import generate_csrf
from database import can_edit, folder_role, get_db, login_required, note_role, sanitize_html
from routes.auth import AUTH_THEME_CSS, THEME_TOGGLE_JS
from routes.files import save_uploaded_file

notes_bp = Blueprint("notes", __name__)

FOLDER_COLOR_RE = re.compile(r"#[0-9a-fA-F]{6}")
FOLDER_ICON_MAX_BYTES = 32


@notes_bp.route("/create-folder", methods=["POST"])
@login_required
def create_folder():
    name = request.form.get("name", "").strip()
    if name:
        db = get_db()
        cur = db.execute(
            "INSERT INTO folders (name, owner_id) VALUES (?, ?)",
            (name, session["user_id"]),
        )
        db.commit()
        return redirect(url_for("notes.dashboard", folder=cur.lastrowid))
    return redirect(url_for("notes.dashboard"))


@notes_bp.route("/delete-folder/<int:folder_id>", methods=["POST"])
@login_required
def delete_folder(folder_id):
    db = get_db()
    owned = db.execute(
        "SELECT id FROM folders WHERE id = ? AND owner_id = ?", (folder_id, session["user_id"])
    ).fetchone()
    if not owned:
        abort(404)
    db.execute("UPDATE notes SET folder_id = NULL WHERE folder_id = ?", (folder_id,))
    db.execute("UPDATE files SET folder_id = NULL WHERE folder_id = ?", (folder_id,))
    db.execute("DELETE FROM folder_shares WHERE folder_id = ?", (folder_id,))
    db.execute("DELETE FROM folders WHERE id = ? AND owner_id = ?", (folder_id, session["user_id"]))
    db.commit()
    return redirect(url_for("notes.dashboard"))


@notes_bp.route("/folder-style/<int:folder_id>", methods=["POST"])
@login_required
def folder_style(folder_id):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        abort(400)
    new_color = payload.get("color")
    new_icon = payload.get("icon")
    # Farbe: nur #RRGGBB (so schickt es die Palette im Dashboard).
    if new_color is not None and not (isinstance(new_color, str) and FOLDER_COLOR_RE.fullmatch(new_color)):
        abort(400)
    # Icon: Text oder leer, begrenzt in Bytes, ohne Steuerzeichen.
    if new_icon is not None and not (
        isinstance(new_icon, str)
        and len(new_icon.encode("utf-8")) <= FOLDER_ICON_MAX_BYTES
        and not any(ord(ch) < 32 or ord(ch) == 127 for ch in new_icon)
    ):
        abort(400)
    db = get_db()
    folder = db.execute(
        "SELECT id, color, icon FROM folders WHERE id = ? AND owner_id = ?",
        (folder_id, session["user_id"]),
    ).fetchone()
    if not folder:
        abort(404)
    if new_color is None:
        new_color = folder["color"]
    if new_icon is None:
        new_icon = folder["icon"]
    db.execute("UPDATE folders SET color = ?, icon = ? WHERE id = ?", (new_color, new_icon, folder_id))
    db.commit()
    return {"ok": True}


@notes_bp.route("/share-folder/<int:folder_id>", methods=["POST"])
@login_required
def share_folder(folder_id):
    target_username = request.form.get("username", "").strip()
    permission = "edit" if request.form.get("permission") == "edit" else "read"
    db = get_db()
    folder = db.execute(
        "SELECT id FROM folders WHERE id = ? AND owner_id = ?",
        (folder_id, session["user_id"]),
    ).fetchone()
    target_user = db.execute("SELECT id FROM users WHERE username = ?", (target_username,)).fetchone()
    if folder and target_user and target_user["id"] != session["user_id"]:
        db.execute(
            """
            INSERT INTO folder_shares (folder_id, user_id, permission)
            VALUES (?, ?, ?)
            ON CONFLICT(folder_id, user_id) DO UPDATE SET permission = excluded.permission
            """,
            (folder_id, target_user["id"], permission),
        )
        db.commit()
    return redirect(url_for("notes.dashboard", folder=folder_id))


@notes_bp.route("/unshare-folder/<int:folder_id>/<int:target_user_id>", methods=["POST"])
@login_required
def unshare_folder(folder_id, target_user_id):
    db = get_db()
    folder = db.execute(
        "SELECT id FROM folders WHERE id = ? AND owner_id = ?",
        (folder_id, session["user_id"]),
    ).fetchone()
    if not folder:
        abort(404)
    db.execute(
        "DELETE FROM folder_shares WHERE folder_id = ? AND user_id = ?",
        (folder_id, target_user_id),
    )
    db.commit()
    return redirect(url_for("notes.dashboard", folder=folder_id))


@notes_bp.route("/delete-note/<int:note_id>", methods=["POST"])
@login_required
def delete_note(note_id):
    folder_id = request.form.get("folder_id")
    db = get_db()
    if not can_edit(note_role(db, note_id, session["user_id"])):
        abort(404)
    # Anhaenge bleiben erhalten (Ordner-Zugriff), verlieren nur die Verknuepfung zur geloeschten Notiz.
    db.execute("UPDATE files SET note_id = NULL WHERE note_id = ?", (note_id,))
    db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db.commit()
    if folder_id:
        return redirect(url_for("notes.dashboard", folder=folder_id))
    return redirect(url_for("notes.dashboard"))


@notes_bp.route("/note/<int:note_id>", methods=["GET", "POST"])
@login_required
def note_detail(note_id):
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    role = note_role(db, note_id, session["user_id"]) if note else None
    if not note or role is None:
        abort(404)

    if request.method == "POST":
        if not can_edit(role):
            abort(403)
        title = request.form.get("title", "").strip() or note["title"]
        content = sanitize_html(request.form.get("content", note["content"]))
        db.execute(
            "UPDATE notes SET title = ?, content = ?, last_editor = ? WHERE id = ?",
            (title, content, session.get("username"), note_id),
        )
        db.commit()
        if request.headers.get("X-CSRF-Token"):
            return {"ok": True}
        return redirect(
            url_for("notes.dashboard", folder=note["folder_id"])
            if note["folder_id"]
            else url_for("notes.dashboard")
        )

    user_row = db.execute(
        "SELECT bg_image, bg_blur FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()
    bg_image = user_row["bg_image"] if user_row else None
    bg_blur = user_row["bg_blur"] if user_row else 0

    return render_template_string(
        r"""
        <!DOCTYPE html>
        <html lang="de">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>{{ note['title'] }} - SecretVault</title>
            <script>if (localStorage.getItem("theme") === "light") document.documentElement.classList.add("light-mode");</script>
            <style>""" + AUTH_THEME_CSS + r"""
            body { display: flex; flex-direction: column; align-items: center; justify-content: flex-start; min-height: 100vh; padding: 22px; }
            .editor-shell {
                width: 100%; max-width: 1240px; min-width: 320px;
                background: var(--bg-surface); backdrop-filter: blur(16px);
                border: 1px solid var(--border-color); border-radius: 14px;
                padding: 24px 28px; box-shadow: 0 20px 48px var(--shadow-heavy);
                resize: horizontal; overflow: auto;
                transition: max-width 0.2s ease, min-height 0.2s ease;
            }
            .editor-shell.size-compact { max-width: 920px; }
            .editor-shell.size-wide { max-width: 1320px; }
            .editor-shell.size-full {
                max-width: calc(100vw - 44px); min-height: calc(100vh - 44px);
                display: flex; flex-direction: column;
            }
            .editor-shell.size-full #full-note-form { flex: 1; display: flex; flex-direction: column; }
            .editor-shell.size-full .rich-doc-editor { flex: 1; min-height: 460px; max-height: none; }
            .editor-top { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
            .editor-top-controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
            .size-switch { display: inline-flex; background: var(--bg-body); border: 1px solid var(--border-color); border-radius: 7px; padding: 2px; }
            .size-switch button { background: transparent; border: none; color: var(--text-secondary); padding: 5px 10px; border-radius: 5px; cursor: pointer; font-family: inherit; font-size: 0.78rem; font-weight: 600; }
            .size-switch button.active { background: var(--bg-surface-solid); color: var(--accent); box-shadow: 0 1px 3px rgba(0,0,0,0.25); }
            .title-input-lg { font-size: 1.08rem; font-weight: 600; padding: 11px 13px; }
            .word-toolbar { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; padding: 8px 10px; margin-bottom: 10px; background: var(--bg-surface-solid); border: 1px solid var(--border-color); border-radius: 8px; }
            .word-toolbar button, .word-toolbar select { background: var(--bg-body); color: var(--text-primary); border: 1px solid var(--border-color); border-radius: 6px; padding: 5px 10px; font-family: inherit; font-size: 0.84rem; cursor: pointer; }
            .word-toolbar button:hover, .word-toolbar select:hover { border-color: var(--accent); background: var(--bg-hover); }
            .toolbar-sep { width: 1px; height: 22px; background: var(--border-color); margin: 0 2px; }
            .color-pick-wrap { display: inline-flex; align-items: center; gap: 4px; font-size: 0.78rem; color: var(--text-secondary); background: var(--bg-body); border: 1px solid var(--border-color); border-radius: 6px; padding: 3px 7px; }
            .color-pick-wrap input[type="color"] { width: 22px; height: 22px; padding: 0; margin: 0; border: none; background: transparent; cursor: pointer; }
            .rich-doc-editor { min-height: 440px; max-height: 68vh; overflow-y: auto; padding: 20px 24px; margin-bottom: 10px; border-radius: 8px; border: 1px solid var(--border-color); background: var(--bg-surface-solid); color: var(--text-primary); font-size: 1rem; line-height: 1.65; outline: none; resize: vertical; }
            .rich-doc-editor:focus { border-color: var(--accent); }
            .rich-doc-editor h1 { font-size: 1.55rem; margin: 12px 0 6px; }
            .rich-doc-editor h2 { font-size: 1.25rem; margin: 10px 0 6px; }
            .rich-doc-editor p { margin: 0 0 8px; }
            .doc-statusbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; padding: 7px 12px; margin-bottom: 14px; background: var(--bg-body); border: 1px solid var(--border-color); border-radius: 7px; font-size: 0.78rem; color: var(--text-muted); }
            .doc-statusbar strong { color: var(--text-secondary); }
            .editor-actions { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
            .editor-actions-left { display: flex; gap: 10px; flex-wrap: wrap; }
            .editor-actions .btn-save, .editor-actions .btn-secondary { width: auto; margin-top: 0; padding: 10px 20px; }
            </style>
        </head>
        <body class="{% if bg_image %}has-custom-bg{% endif %}">
            {% if bg_image %}
            <div id="custom-bg-layer" style="position: fixed; inset: 0; z-index: -1; pointer-events: none; overflow: hidden;">
                <div style="width: 100%; height: 100%; background: url('/bg-image/{{ bg_image }}') center / cover no-repeat; filter: blur({{ (bg_blur or 0) * 0.25 }}px); transform: scale(1.08);"></div>
                <div style="position: absolute; inset: 0; background: rgba(15, 23, 42, 0.35);"></div>
            </div>
            {% endif %}
            <main class="editor-shell size-wide" id="editor-shell">
                <div class="editor-top">
                    <div>
                        <span class="brand-badge">📝 SecretVault • Dokument-Editor</span>
                        <h1 style="margin-top: 8px;">Notiz bearbeiten</h1>
                    </div>
                    <div class="editor-top-controls">
                        <div class="size-switch" role="group" aria-label="Editorgröße wählen">
                            <button type="button" data-size="compact">Kompakt</button>
                            <button type="button" data-size="wide" class="active">Breit</button>
                            <button type="button" data-size="full">⛶ Vollbild</button>
                        </div>
                        <button type="button" class="theme-mini-btn" id="auth-theme-btn">🌙 / ☀️</button>
                    </div>
                </div>
                <form method="post" id="full-note-form"{% if not editable %} onsubmit="return false"{% endif %}>
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <input type="hidden" name="content" id="hidden-note-content">
                    <label for="note-title-input">Titel</label>
                    <input id="note-title-input" class="title-input-lg" type="text" name="title" value="{{ note['title'] }}" required{% if not editable %} readonly{% endif %}>
                    <label>Formatierung & Inhalt</label>
                    {% if editable %}<div class="word-toolbar" role="toolbar">
                        <select id="format-block-select" title="Absatzformat">
                            <option value="P">Normaler Text</option>
                            <option value="H1">Überschrift 1</option>
                            <option value="H2">Überschrift 2</option>
                        </select>
                        <div class="toolbar-sep"></div>
                        <button type="button" data-cmd="bold"><strong>B</strong></button>
                        <button type="button" data-cmd="italic"><em>I</em></button>
                        <button type="button" data-cmd="underline"><u>U</u></button>
                        <button type="button" data-cmd="strikeThrough"><s>S</s></button>
                        <div class="toolbar-sep"></div>
                        <button type="button" data-cmd="insertUnorderedList">• Liste</button>
                        <button type="button" data-cmd="insertOrderedList">1. Liste</button>
                        <div class="toolbar-sep"></div>
                        <button type="button" data-cmd="justifyLeft">⬅</button>
                        <button type="button" data-cmd="justifyCenter">↔</button>
                        <button type="button" data-cmd="justifyRight">➡</button>
                        <div class="toolbar-sep"></div>
                        <label class="color-pick-wrap">A <input type="color" id="fore-color-picker" value="#38bdf8"></label>
                        <label class="color-pick-wrap">🖍️ <input type="color" id="hilite-color-picker" value="#facc15"></label>
                        <button type="button" data-cmd="removeFormat">Tx</button>
                        <div class="toolbar-sep"></div>
                        <button type="button" data-cmd="undo">↶</button>
                        <button type="button" data-cmd="redo">↷</button>
                    </div>{% endif %}
                    <div class="rich-doc-editor" id="rich-doc-editor" contenteditable="{{ 'true' if editable else 'false' }}">{{ note_html | sanitize }}</div>
                    <div class="doc-statusbar">
                        <span>Autor: <strong>{{ note['author'] }}</strong>{% if note['last_editor'] %} • Zuletzt bearbeitet von <strong>{{ note['last_editor'] }}</strong>{% endif %} • Erstellt am <strong>{{ note['created_at'] }}</strong></span>
                        <span id="doc-word-stats">0 Wörter • 0 Zeichen</span>
                    </div>
                    <div class="editor-actions">
                        <div class="editor-actions-left">
                            {% if editable %}<button class="btn-save" type="submit">💾 Speichern</button>{% endif %}
                            <a class="btn-secondary" href="/dashboard{% if note['folder_id'] %}?folder={{ note['folder_id'] }}{% endif %}">← Zurück</a>
                        </div>
                        <span style="font-size: 0.78rem; color: var(--text-muted);">Tipp: Unten rechts an der Ecke ziehen, um die Höhe anzupassen</span>
                    </div>
                </form>
            </main>
            <script>
                """ + THEME_TOGGLE_JS + r"""
                const shellEl = document.getElementById("editor-shell");
                const sizeBtns = document.querySelectorAll(".size-switch button[data-size]");
                const editorEl = document.getElementById("rich-doc-editor");
                const hiddenContentEl = document.getElementById("hidden-note-content");
                const blockSelectEl = document.getElementById("format-block-select");
                const foreColorEl = document.getElementById("fore-color-picker");
                const hiliteColorEl = document.getElementById("hilite-color-picker");
                const formEl = document.getElementById("full-note-form");
                const wordStatsEl = document.getElementById("doc-word-stats");

                function applyEditorSize(mode) {
                    const validMode = ["compact", "wide", "full"].includes(mode) ? mode : "wide";
                    shellEl.classList.remove("size-compact", "size-wide", "size-full");
                    shellEl.style.width = "";
                    editorEl.style.height = "";
                    shellEl.classList.add("size-" + validMode);
                    sizeBtns.forEach((b) => b.classList.toggle("active", b.dataset.size === validMode));
                    localStorage.setItem("noteEditorSize", validMode);
                }
                applyEditorSize(localStorage.getItem("noteEditorSize") || "wide");
                sizeBtns.forEach((btn) => btn.addEventListener("click", () => applyEditorSize(btn.dataset.size)));

                function updateWordStats() {
                    const plain = (editorEl.innerText || "").trim();
                    const words = plain ? plain.split(/\s+/).length : 0;
                    wordStatsEl.textContent = `${words} ${words === 1 ? "Wort" : "Wörter"} • ${plain.length} Zeichen`;
                }
                updateWordStats();
                editorEl.addEventListener("input", updateWordStats);

                function runCmd(cmd, value = null) {
                    document.execCommand(cmd, false, value);
                    editorEl.focus();
                    updateWordStats();
                }
                document.querySelectorAll(".word-toolbar button[data-cmd]").forEach((btn) => btn.addEventListener("click", () => runCmd(btn.dataset.cmd)));
                if (blockSelectEl) blockSelectEl.addEventListener("change", () => runCmd("formatBlock", blockSelectEl.value));
                if (foreColorEl) foreColorEl.addEventListener("input", () => runCmd("foreColor", foreColorEl.value));
                if (hiliteColorEl) hiliteColorEl.addEventListener("input", () => runCmd("hiliteColor", hiliteColorEl.value));
                if (formEl) formEl.addEventListener("submit", () => { hiddenContentEl.value = editorEl.innerHTML; });
            </script>
        </body>
        </html>
        """,
        note=note,
        note_html=sanitize_html(note["content"]),
        bg_image=bg_image,
        bg_blur=bg_blur,
        editable=can_edit(role),
    )


@notes_bp.route("/", methods=["GET", "POST"])
@notes_bp.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():
    db = get_db()
    uid = session["user_id"]
    username = session.get("username")

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "").strip()
        folder_raw = request.form.get("folder_id", "").strip()
        folder_id = int(folder_raw) if folder_raw.isdigit() else None
        if folder_id is not None and not can_edit(folder_role(db, folder_id, uid)):
            abort(403)
        content = sanitize_html(content)
        if title and content:
            cur = db.execute(
                """
                INSERT INTO notes (title, content, author, last_editor, created_at, folder_id, owner_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (title, content, username, username, datetime.now().strftime("%d.%m.%Y %H:%M"), folder_id, uid),
            )
            db.commit()
            save_uploaded_file(request.files.get("attachment"), folder_id, cur.lastrowid)
        return redirect(url_for("notes.dashboard", folder=folder_id) if folder_id else url_for("notes.dashboard"))

    user_row = db.execute(
        "SELECT avatar, first_name, last_name, email, bg_image, bg_blur FROM users WHERE id = ?",
        (uid,),
    ).fetchone()

    folders = [
        tuple(r)
        for r in db.execute(
            "SELECT id, name, color, icon FROM folders WHERE owner_id = ? ORDER BY name ASC",
            (uid,),
        ).fetchall()
    ]

    shared_folders = [
        tuple(r)
        for r in db.execute(
            """
            SELECT f.id, f.name, f.color, f.icon, fs.permission, u.username
            FROM folder_shares fs
            JOIN folders f ON f.id = fs.folder_id
            JOIN users u ON u.id = f.owner_id
            WHERE fs.user_id = ?
            ORDER BY f.name ASC
            """,
            (uid,),
        ).fetchall()
    ]

    folder_param = request.args.get("folder", "").strip()
    active_folder = int(folder_param) if folder_param.isdigit() else None
    active_folder_name = None
    active_folder_color = "#38bdf8"
    active_folder_icon = ""
    is_folder_owner = True
    can_edit_folder = True
    folder_owner_name = username
    folder_shares_list = []

    if active_folder is not None and folder_role(db, active_folder, uid) is None:
        active_folder = None
    if active_folder is not None:
        f_row = db.execute(
            """
            SELECT f.id, f.name, f.color, f.icon, f.owner_id, u.username AS owner_name
            FROM folders f
            JOIN users u ON u.id = f.owner_id
            WHERE f.id = ?
            """,
            (active_folder,),
        ).fetchone()
        if f_row:
            active_folder_name = f_row["name"]
            active_folder_color = f_row["color"] or "#38bdf8"
            active_folder_icon = f_row["icon"] or ""
            folder_owner_name = f_row["owner_name"]
            is_folder_owner = f_row["owner_id"] == uid
            if not is_folder_owner:
                can_edit_folder = can_edit(folder_role(db, active_folder, uid))

            folder_shares_list = [
                tuple(r)
                for r in db.execute(
                    """
                    SELECT u.id, u.username, fs.permission
                    FROM folder_shares fs
                    JOIN users u ON u.id = fs.user_id
                    WHERE fs.folder_id = ?
                    """,
                    (active_folder,),
                ).fetchall()
            ]
        else:
            active_folder = None

    if active_folder is not None:
        note_rows = db.execute(
            "SELECT id, title, content, author, last_editor, created_at FROM notes WHERE folder_id = ? ORDER BY id DESC",
            (active_folder,),
        ).fetchall()
        file_rows = db.execute(
            "SELECT id, filename, size_label, uploaded_by, uploaded_at, note_id FROM files WHERE folder_id = ? ORDER BY id DESC",
            (active_folder,),
        ).fetchall()
    else:
        # Eigene Eintraege, die nicht in einem fremden Ordner liegen (dort gilt nur die Ordner-Freigabe).
        note_rows = db.execute(
            """
            SELECT id, title, content, author, last_editor, created_at FROM notes
            WHERE owner_id = ? AND (folder_id IS NULL OR folder_id IN (SELECT id FROM folders WHERE owner_id = ?))
            ORDER BY id DESC
            """,
            (uid, uid),
        ).fetchall()
        file_rows = db.execute(
            """
            SELECT id, filename, size_label, uploaded_by, uploaded_at, note_id FROM files
            WHERE owner_id = ?
              AND (folder_id IS NULL OR folder_id IN (SELECT id FROM folders WHERE owner_id = ?))
              AND (note_id IS NULL OR note_id IN (
                    SELECT id FROM notes WHERE folder_id IS NULL OR folder_id IN (SELECT id FROM folders WHERE owner_id = ?)))
            ORDER BY id DESC
            """,
            (uid, uid, uid),
        ).fetchall()

    notes = [
        (r["id"], r["title"], sanitize_html(r["content"]), r["author"], r["last_editor"], r["created_at"])
        for r in note_rows
    ]
    note_files_map = {}
    files = []
    for fr in file_rows:
        files.append((fr["id"], fr["filename"], fr["size_label"], fr["uploaded_by"], fr["uploaded_at"]))
        if fr["note_id"]:
            note_files_map.setdefault(fr["note_id"], []).append((fr["id"], fr["filename"], fr["size_label"]))

    return render_template(
        "dashboard.html",
        username=username,
        folders=folders,
        shared_folders=shared_folders,
        notes=notes,
        files=files,
        note_files_map=note_files_map,
        active_folder=active_folder,
        active_folder_name=active_folder_name,
        active_folder_color=active_folder_color,
        active_folder_icon=active_folder_icon,
        is_folder_owner=is_folder_owner,
        can_edit_folder=can_edit_folder,
        folder_owner_name=folder_owner_name,
        folder_shares_list=folder_shares_list,
        avatar=user_row["avatar"] if user_row else None,
        first_name=user_row["first_name"] if user_row else "",
        last_name=user_row["last_name"] if user_row else "",
        email=user_row["email"] if user_row else "",
        bg_image=user_row["bg_image"] if user_row else None,
        bg_blur=user_row["bg_blur"] if user_row else 0,
        csrf_token=generate_csrf(),
    )
