from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent


class Config:
    SECRET_KEY = "vulnspectra-dev-key"
    DATABASE_PATH = str(BASE_DIR / "vulnspectra.db")
    REPORTS_DIR = str(BASE_DIR / "reports")
    DEFAULT_SCAN_TARGET = "127.0.0.1"
    SCHEDULER_INTERVAL_HOURS = 12
    EMAIL_ENABLED = False
    SMTP_HOST = "smtp.gmail.com"
    SMTP_PORT = 587
    SMTP_USERNAME = ""
    SMTP_PASSWORD = ""
    ALERT_SENDER = "alerts@vulnspectra.local"
    ALERT_RECIPIENT = "admin@vulnspectra.local"
    RISK_ALERT_THRESHOLD = 75
