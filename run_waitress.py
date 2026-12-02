import os
from pathlib import Path
from dotenv import load_dotenv
from waitress import serve

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env", override=False)

from app import app, init_db  # noqa: E402

if __name__ == "__main__":
    if not os.environ.get("SECRET_KEY"):
        raise RuntimeError("SECRET_KEY fehlt! Bitte in .env oder als Umgebungsvariable setzen.")

    init_db()

    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    threads = int(os.environ.get("WAITRESS_THREADS", "4"))

    print(f"Starte Waitress auf http://{host}:{port} (Threads: {threads})...")
    serve(app, host=host, port=port, threads=threads)