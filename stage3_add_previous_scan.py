
import sqlite3

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

previous_scan = [
    ("Web-Server-01", "CVE-2025-12345", "Open"),
    ("Database-01", "CVE-2024-45678", "Open"),
    ("Mail-Server-01", "CVE-2023-11111", "Open")
]

previous_date = "2025-10-14"

for asset, cve, status in previous_scan:
    cursor.execute("""
    INSERT INTO scan_runs
    (scan_date, asset_name, cve_id, status)
    VALUES (?, ?, ?, ?)
    """, (previous_date, asset, cve, status))

connection.commit()
connection.close()

print("Previous scan saved.")
