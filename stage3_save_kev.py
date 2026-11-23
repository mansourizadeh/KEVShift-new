
import sqlite3

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

kev_date = "2026-11-16"

kev_cves = [
    "CVE-2025-12345",
    "CVE-2024-45678",
    "CVE-2023-11111"
]

for cve_id in kev_cves:
    cursor.execute("""
    INSERT INTO kev_snapshots (snapshot_date, cve_id)
    VALUES (?, ?)
    """, (kev_date, cve_id))

connection.commit()

print("KEV records saved successfully.")

connection.close()
