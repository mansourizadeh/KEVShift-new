
import sqlite3

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

cursor.execute("""
SELECT MAX(snapshot_date)
FROM kev_snapshots
""")

latest_date = cursor.fetchone()[0]

print("Latest KEV date:", latest_date)

cursor.execute("""
SELECT cve_id
FROM kev_snapshots
WHERE snapshot_date = ?
""", (latest_date,))

latest_cves = cursor.fetchall()

print("Latest KEV CVEs:")

for cve in latest_cves:
    print(cve[0])

connection.close()
