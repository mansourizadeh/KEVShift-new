
import sqlite3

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

latest_scan_date = scan_dates[0][0]
previous_scan_date = scan_dates[1][0]

print("Previous scan:", previous_scan_date)
print("Latest scan:", latest_scan_date)

# Get the latest two KEV snapshot dates
cursor.execute("""
SELECT DISTINCT snapshot_date
FROM kev_snapshots
ORDER BY snapshot_date DESC
LIMIT 2
""")

kev_dates = cursor.fetchall()

latest_kev_date = kev_dates[0][0]
previous_kev_date = kev_dates[1][0]

print("Previous KEV:", previous_kev_date)
print("Latest KEV:", latest_kev_date)

connection.close()
