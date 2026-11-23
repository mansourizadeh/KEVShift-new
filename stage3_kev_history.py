
import sqlite3

connection = sqlite3.connect("data/kevshift.db")

cursor = connection.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS kev_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_date TEXT,
    cve_id TEXT
)
""")

connection.commit()
connection.close()

print("KEV history table created successfully.")
