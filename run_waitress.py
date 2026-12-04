import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env", override=False)

from app import app, init_db  # noqa: E402


def serve_tls(cert_file: str, key_file: str, host: str, port: int, threads: int) -> None:
    """HTTPS über cheroot (Waitress kann kein TLS)."""
    from cheroot.ssl.builtin import BuiltinSSLAdapter
    from cheroot.wsgi import Server

    server = Server((host, port), app, numthreads=threads)
    server.ssl_adapter = BuiltinSSLAdapter(cert_file, key_file)
    print(f"Starte HTTPS auf https://{host}:{port} (Threads: {threads})...")
    try:
        server.start()
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    if not os.environ.get("SECRET_KEY"):
        raise RuntimeError("SECRET_KEY fehlt! Bitte in .env oder als Umgebungsvariable setzen.")

    init_db()

    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    threads = int(os.environ.get("WAITRESS_THREADS", "4"))
    cert_file = os.environ.get("SSL_CERT")
    key_file = os.environ.get("SSL_KEY")

    if cert_file or key_file:
        if not (cert_file and key_file and Path(cert_file).is_file() and Path(key_file).is_file()):
            raise RuntimeError("SSL_CERT und SSL_KEY müssen auf vorhandene Dateien zeigen.")
        serve_tls(cert_file, key_file, host, port, threads)
    else:
        from waitress import serve

        print(f"Starte Waitress auf http://{host}:{port} (Threads: {threads})...")
        serve(app, host=host, port=port, threads=threads)
