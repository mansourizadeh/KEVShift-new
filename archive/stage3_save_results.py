
import sqlite3
from datetime import date

from stage3_change_function import detect_changes

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

# Read the latest comparison results
# For now, use the same test data as before

previous_scan = {
    ("Web-Server-01", "CVE-2025-12345"),
    ("Database-01", "CVE-2024-45678"),
    ("Mail-Server-01", "CVE-2023-11111")
}

latest_scan = {
    ("Web-Server-01", "CVE-2025-12345"),
    ("Database-01", "CVE-2024-45678"),
    ("Mail-Server-01", "CVE-2023-11111")
}

previous_kev = {
    "CVE-2024-45678"
}

latest_kev = {
    "CVE-2024-45678",
    "CVE-2025-12345",
    "CVE-2023-11111"
}

results = detect_changes(
    previous_scan,
    latest_scan,
    previous_kev,
    latest_kev
)

review_date = date.today().isoformat()


for result in results:

    cursor.execute("""
    SELECT id FROM review_results
    WHERE review_date = ?
    AND asset_name = ?
    AND cve_id = ?
    AND change_type = ?
    """, (
        review_date,
        result["asset_name"],
        result["cve_id"],
        result["change"]
    ))

    existing_record = cursor.fetchone()

    if existing_record is None:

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

print("Review results saved successfully.")

connection.close()
