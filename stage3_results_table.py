
import sqlite3

connection = sqlite3.connect("data/kevshift.db")
cursor = connection.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS review_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    review_date TEXT,
    asset_name TEXT,
    cve_id TEXT,
    change_type TEXT
)
""")

connection.commit()
connection.close()

print("Review results table created.")

