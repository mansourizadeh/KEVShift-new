
import database

database.init_db()

print("Database initialized successfully!")

scans = database.get_scan_history()
print("Scan records:", len(scans))

kev = database.get_kev_history()
print("KEV records:", len(kev))

reviews = database.get_review_history()
print("Review records:", len(reviews))
