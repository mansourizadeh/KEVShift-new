"""
OBSOLETE SCRIPT - DO NOT RUN.

This script belongs to an earlier version of KEVShift.
It uses an outdated database structure and may delete database records.

The current application uses database.py for database management.
This file is kept only for historical reference.
"""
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
