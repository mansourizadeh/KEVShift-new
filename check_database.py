
import database

print("SQLite database location:")
print(database.DATABASE_PATH)

print("\nDoes save_scan_findings exist?")
print(hasattr(database, "save_scan_findings"))

print("\nAvailable database functions:")

for name in dir(database):
    if not name.startswith("_") and callable(getattr(database, name)):
        print(name)
