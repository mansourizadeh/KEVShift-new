import database

connection = database.get_connection()
cursor = connection.cursor()

cursor.execute("""
    SELECT review_date, asset_name, cve_id, change_type, COUNT(*)
    FROM review_results
    GROUP BY review_date, asset_name, cve_id, change_type
    HAVING COUNT(*) > 1
""")

duplicates = cursor.fetchall()

if duplicates:
    print("Duplicate review records found:")
    for row in duplicates:
        print(row)
else:
    print("No duplicate review records found.")

connection.close()