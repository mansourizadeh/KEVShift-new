
import database
from csv_importer import import_scan_csv

findings = import_scan_csv("data/sample_scan.csv")

database.save_scan_findings(findings)

print("CSV findings saved to database!")

scans = database.get_scan_history()

for scan in scans:
    print(scan)
