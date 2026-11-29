
import sqlite3

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

print("SCAN RECORDS")

cursor.execute("""
SELECT scan_date, asset_name, cve_id
FROM scan_runs
ORDER BY scan_date
""")

for row in cursor.fetchall():
    print(row)

print("\nKEV RECORDS")

cursor.execute("""
SELECT snapshot_date, cve_id
FROM kev_snapshots
ORDER BY snapshot_date
""")

for row in cursor.fetchall():
    print(row)

connection.close()
