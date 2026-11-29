
import sqlite3

from stage3_change_function import detect_changes

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

# Get the latest two scan dates
cursor.execute("""
SELECT DISTINCT scan_date
FROM scan_runs
ORDER BY scan_date DESC
LIMIT 2
""")

scan_dates = cursor.fetchall()

if len(scan_dates) < 2:
    print("Not enough scan history.")
    connection.close()
    exit()

previous_scan_date = scan_dates[1][0]
latest_scan_date = scan_dates[0][0]

# Get the latest two KEV dates
cursor.execute("""
SELECT DISTINCT snapshot_date
FROM kev_snapshots
ORDER BY snapshot_date DESC
LIMIT 2
""")

kev_dates = cursor.fetchall()

if len(kev_dates) < 2:
    print("Not enough KEV history.")
    connection.close()
    exit()

previous_kev_date = kev_dates[1][0]
latest_kev_date = kev_dates[0][0]

# Read previous scan
cursor.execute("""
SELECT asset_name, cve_id
FROM scan_runs
WHERE scan_date = ?
""", (previous_scan_date,))

previous_scan = set(cursor.fetchall())

# Read latest scan
cursor.execute("""
SELECT asset_name, cve_id
FROM scan_runs
WHERE scan_date = ?
""", (latest_scan_date,))

latest_scan = set(cursor.fetchall())

# Read previous KEV
cursor.execute("""
SELECT cve_id
FROM kev_snapshots
WHERE snapshot_date = ?
""", (previous_kev_date,))

previous_kev = {row[0] for row in cursor.fetchall()}

# Read latest KEV
cursor.execute("""
SELECT cve_id
FROM kev_snapshots
WHERE snapshot_date = ?
""", (latest_kev_date,))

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
