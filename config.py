import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
LOCAL_BG_DIR = os.path.join(INSTANCE_DIR, "backgrounds")
LOCAL_MEDIA_DIR = os.path.join(INSTANCE_DIR, "media")

SECRET_KEY = os.environ.get("SECRETVAULT_SECRET_KEY", "bitte-durch-sicheren-key-ersetzen")
MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB
NAS_UPLOAD_DIR = r"\\192.168.178.45\FRITZ.NASzaissz\VOLUME\SecretVault_Files"
ALLOWED_BG_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
ALLOWED_IMG_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}