
import sqlite3

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

previous_kev = [
    "CVE-2024-45678"
]

previous_date = "2026-11-15"

for cve_id in previous_kev:
    cursor.execute("""
    INSERT INTO kev_snapshots (snapshot_date, cve_id)
    VALUES (?, ?)
    """, (previous_date, cve_id))

connection.commit()
connection.close()

print("Previous KEV snapshot saved.")
