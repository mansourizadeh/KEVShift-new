
import csv
import sqlite3

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

with open("data/sample_scan.csv", "r", encoding="utf-8-sig") as file:
    reader = csv.DictReader(file)

    for row in reader:

        # Check for an existing finding
        cursor.execute("""
        SELECT id FROM scan_runs
        WHERE scan_date = ?
        AND asset_name = ?
        AND cve_id = ?
        """, (
            row["scan_date"],
            row["asset_name"],
            row["cve_id"]
        ))

        existing_record = cursor.fetchone()

        if existing_record is None:

            cursor.execute("""
            INSERT INTO scan_runs
            (scan_date, asset_name, cve_id, status)
            VALUES (?, ?, ?, ?)
            """, (
                row["scan_date"],
                row["asset_name"],
                row["cve_id"],
                row["status"]
            ))

            print("New finding saved:", row["cve_id"])

        else:
            print("Duplicate skipped:", row["cve_id"])

connection.commit()
connection.close()

print("Import completed!")
