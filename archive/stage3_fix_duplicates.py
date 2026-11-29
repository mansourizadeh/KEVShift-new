
import sqlite3

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

cursor.execute("""
DELETE FROM scan_runs
WHERE id NOT IN (
    SELECT MIN(id)
    FROM scan_runs
    GROUP BY scan_date, asset_name, cve_id
)
""")

cursor.execute("""
CREATE UNIQUE INDEX IF NOT EXISTS
unique_scan_finding
ON scan_runs (scan_date, asset_name, cve_id)
""")

connection.commit()
connection.close()

print("Duplicate records removed.")
print("Unique constraint created.")
