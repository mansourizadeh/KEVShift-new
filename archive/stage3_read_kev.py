
import sqlite3

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

cursor.execute("""
SELECT snapshot_date, cve_id
FROM kev_snapshots
""")

records = cursor.fetchall()

for record in records:
    print("Date:", record[0])
    print("CVE:", record[1])
    print("----------------")

connection.close()
