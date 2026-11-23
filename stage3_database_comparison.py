
import sqlite3

from stage3_change_function import detect_changes

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

# Read previous scan
cursor.execute("""
SELECT asset_name, cve_id
FROM scan_runs
WHERE scan_date = ?
""", ("2025-10-14",))

previous_scan = set(cursor.fetchall())

# Read latest scan
cursor.execute("""
SELECT asset_name, cve_id
FROM scan_runs
WHERE scan_date = ?
""", ("2025-10-15",))

latest_scan = set(cursor.fetchall())

# Read previous KEV
cursor.execute("""
SELECT cve_id
FROM kev_snapshots
WHERE snapshot_date = ?
""", ("2026-11-15",))

previous_kev = {row[0] for row in cursor.fetchall()}

# Read latest KEV
cursor.execute("""
SELECT cve_id
FROM kev_snapshots
WHERE snapshot_date = ?
""", ("2026-11-16",))

latest_kev = {row[0] for row in cursor.fetchall()}

connection.close()

# Detect changes
results = detect_changes(
    previous_scan,
    latest_scan,
    previous_kev,
    latest_kev
)

for result in results:
    print(result)
