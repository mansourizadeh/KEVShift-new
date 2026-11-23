
import sqlite3

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

cursor.execute("""
SELECT change_type, COUNT(*)
FROM review_results
GROUP BY change_type
""")

results = cursor.fetchall()

print("KEVShift Review Summary")
print("-----------------------")

for result in results:
    print(result[0], ":", result[1])

connection.close()
