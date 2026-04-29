import sqlite3
from contextlib import closing
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    scan_type TEXT NOT NULL,
    system_score INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    summary TEXT,
    network_snapshot TEXT,
    audit_snapshot TEXT
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    source TEXT NOT NULL,
    title TEXT NOT NULL,
    details TEXT,
    severity TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans (id)
);

CREATE TABLE IF NOT EXISTS compliance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    framework TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    status TEXT NOT NULL,
    details TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans (id)
);

CREATE TABLE IF NOT EXISTS risk_scores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    score REAL NOT NULL,
    risk_level TEXT NOT NULL,
    factors TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans (id)
);
"""


def get_connection(database_path):
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    return connection


def init_db(database_path):
    Path(database_path).parent.mkdir(parents=True, exist_ok=True)
    with closing(get_connection(database_path)) as conn:
        conn.executescript(SCHEMA)
        conn.commit()
