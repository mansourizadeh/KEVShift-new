
import sqlite3
from pathlib import Path


DATABASE_PATH = Path("data/kevshift.db")


def get_connection():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(DATABASE_PATH)


def init_db():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_date TEXT NOT NULL,
            asset_name TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            status TEXT
        )
    """)

    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS unique_scan_finding
        ON scan_runs (scan_date, asset_name, cve_id)
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS kev_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            snapshot_date TEXT NOT NULL,
            cve_id TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS review_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            review_date TEXT NOT NULL,
            asset_name TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            change_type TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def get_scan_history():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT scan_date, asset_name, cve_id, status
        FROM scan_runs
        ORDER BY scan_date
    """)

    results = cursor.fetchall()
    connection.close()

    return results


def get_kev_history():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT snapshot_date, cve_id
        FROM kev_snapshots
        ORDER BY snapshot_date
    """)

    results = cursor.fetchall()
    connection.close()

    return results


def get_review_history():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT review_date, asset_name, cve_id, change_type
        FROM review_results
        ORDER BY review_date
    """)

    results = cursor.fetchall()
    connection.close()

    return results


def save_kev_snapshot(snapshot_date, kev_cves):
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        DELETE FROM kev_snapshots
        WHERE snapshot_date = ?
    """, (snapshot_date,))

    for cve_id in kev_cves:
        cursor.execute("""
            INSERT INTO kev_snapshots
            (snapshot_date, cve_id)
            VALUES (?, ?)
        """, (snapshot_date, cve_id))

    connection.commit()
    connection.close()

def save_scan_findings(findings):
    connection = get_connection()
    cursor = connection.cursor()

    for finding in findings:
        cursor.execute("""
            INSERT OR IGNORE INTO scan_runs
            (scan_date, asset_name, cve_id, status)
            VALUES (?, ?, ?, ?)
        """, (
            finding["scan_date"],
            finding["asset_name"],
            finding["cve_id"],
            finding["status"]
        ))

    connection.commit()
    connection.close()


def save_review_results(results, review_date):
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute("""
        DELETE FROM review_results
        WHERE review_date = ?
        """, (review_date,))

    for result in results:
        cursor.execute("""
            INSERT INTO review_results
            (review_date, asset_name, cve_id, change_type)
            VALUES (?, ?, ?, ?)
        """, (
            review_date,
            result["asset_name"],
            result["cve_id"],
            result["change"]
        ))

    connection.commit()
    connection.close()