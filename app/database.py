
import sqlite3
from pathlib import Path

DATABASE = Path(__file__).resolve().parent.parent / "cybershield.db"


def get_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                input_value TEXT NOT NULL,
                result TEXT NOT NULL,
                confidence REAL,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scan_type
            ON scan_history(scan_type)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scanned_at
            ON scan_history(scanned_at)
        """)


def save_scan(scan_type, input_value, result, confidence=None):
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO scan_history (
                scan_type, input_value, result, confidence
            )
            VALUES (?, ?, ?, ?)
        """, (scan_type, input_value, result, confidence))


def get_scan_history(limit=100):
    limit = max(1, min(int(limit), 1000))

    with get_connection() as connection:
        return connection.execute("""
            SELECT *
            FROM scan_history
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()


def get_statistics():
    with get_connection() as connection:
        total = connection.execute("""
            SELECT COUNT(*) FROM scan_history
        """).fetchone()[0]

        phishing = connection.execute("""
            SELECT COUNT(*)
            FROM scan_history
            WHERE LOWER(scan_type) = 'phishing'
        """).fetchone()[0]

        fraud = connection.execute("""
            SELECT COUNT(*)
            FROM scan_history
            WHERE LOWER(scan_type) = 'fraud'
        """).fetchone()[0]

        threats = connection.execute("""
            SELECT COUNT(*)
            FROM scan_history
            WHERE
                (LOWER(scan_type) = 'phishing'
                 AND UPPER(TRIM(result)) = 'PHISHING')
                OR
                (LOWER(scan_type) = 'fraud'
                 AND (
                     UPPER(TRIM(result)) = 'FRAUD'
                     OR LOWER(result) LIKE '%potential fraud%'
                 ))
        """).fetchone()[0]

        phishing_threats = connection.execute("""
            SELECT COUNT(*)
            FROM scan_history
            WHERE LOWER(scan_type) = 'phishing'
              AND UPPER(TRIM(result)) = 'PHISHING'
        """).fetchone()[0]

        fraud_threat_batches = connection.execute("""
            SELECT COUNT(*)
            FROM scan_history
            WHERE LOWER(scan_type) = 'fraud'
              AND (
                  UPPER(TRIM(result)) = 'FRAUD'
                  OR LOWER(result) LIKE '%potential fraud%'
              )
        """).fetchone()[0]

    return {
        "total_scans": total,
        "phishing_scans": phishing,
        "fraud_scans": fraud,
        "threats_detected": threats,
        "phishing_threats": phishing_threats,
        "fraud_threat_batches": fraud_threat_batches,
    }


def get_scan_distribution():
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT scan_type, COUNT(*) AS total
            FROM scan_history
            GROUP BY scan_type
            ORDER BY total DESC
        """).fetchall()

    return [
        {"scan_type": row["scan_type"], "total": row["total"]}
        for row in rows
    ]


def clear_scan_history():
    with get_connection() as connection:
        connection.execute("DELETE FROM scan_history")
