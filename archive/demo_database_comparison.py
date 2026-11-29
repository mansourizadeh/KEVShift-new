
import sqlite3

from database import get_connection
from change_detector import detect_changes


connection = get_connection()
cursor = connection.cursor()

# Get the latest two scan dates
cursor.execute("""
    SELECT DISTINCT scan_date
    FROM scan_runs
    ORDER BY scan_date DESC
    LIMIT 2
""")

scan_dates = [row[0] for row in cursor.fetchall()]

if len(scan_dates) < 2:
    connection.close()
    raise ValueError("At least two scan dates are required.")

latest_scan_date = scan_dates[0]
previous_scan_date = scan_dates[1]

# Get previous scan findings
cursor.execute("""
    SELECT asset_name, cve_id
    FROM scan_runs
    WHERE scan_date = ? AND status = 'Open'
""", (previous_scan_date,))

previous_scan = set(cursor.fetchall())

# Get latest scan findings
cursor.execute("""
    SELECT asset_name, cve_id
    FROM scan_runs
    WHERE scan_date = ? AND status = 'Open'
""", (latest_scan_date,))

latest_scan = set(cursor.fetchall())

# Get the latest two KEV snapshot dates
cursor.execute("""
    SELECT DISTINCT snapshot_date
    FROM kev_snapshots
    ORDER BY snapshot_date DESC
    LIMIT 2
""")

kev_dates = [row[0] for row in cursor.fetchall()]

if len(kev_dates) < 2:
    connection.close()
    raise ValueError("At least two KEV snapshots are required.")

latest_kev_date = kev_dates[0]
previous_kev_date = kev_dates[1]

# Get previous KEV catalog
cursor.execute("""
    SELECT cve_id
    FROM kev_snapshots
    WHERE snapshot_date = ?
""", (previous_kev_date,))

previous_kev = {row[0] for row in cursor.fetchall()}

# Get latest KEV catalog
cursor.execute("""
    SELECT cve_id
    FROM kev_snapshots
    WHERE snapshot_date = ?
""", (latest_kev_date,))

latest_kev = {row[0] for row in cursor.fetchall()}

connection.close()

# Compare database information
results = detect_changes(
    previous_scan,
    latest_scan,
    previous_kev,
    latest_kev
)

print("KEVShift Database Comparison")
print("------------------------")
print("Previous scan:", previous_scan_date)
print("Latest scan:", latest_scan_date)
print("Previous KEV:", previous_kev_date)
print("Latest KEV:", latest_kev_date)
print()

for result in results:
    print(result)
