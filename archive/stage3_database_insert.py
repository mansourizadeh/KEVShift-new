
import sqlite3

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

# Insert a scan finding
cursor.execute("""
INSERT INTO scan_runs (scan_date, asset_name, cve_id, status)
VALUES (?, ?, ?, ?)
""", (
    "2025-10-15",
    "Web-Server-01",
    "CVE-2025-12345",
    "Open"
))

connection.commit()

print("Finding saved successfully!")
cursor.execute("SELECT * FROM scan_runs")

rows = cursor.fetchall()

for row in rows:
    print(row)

connection.close()
