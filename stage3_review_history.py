
import sqlite3

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

cursor.execute("""
SELECT review_date, asset_name, cve_id, change_type
FROM review_results
ORDER BY review_date DESC
""")

results = cursor.fetchall()

print("KEVShift Review History")
print("-----------------------")

for result in results:
    print("Review date:", result[0])
    print("Asset:", result[1])
    print("CVE:", result[2])
    print("Change:", result[3])
    print("-----------------------")

connection.close()
