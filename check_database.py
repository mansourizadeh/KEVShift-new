import database

print("Database file location:")
print(database.__file__)

print("\nDoes save_scan_findings exist?")
print(hasattr(database, "save_scan_findings"))

print("\nAvailable functions:")
print(dir(database))