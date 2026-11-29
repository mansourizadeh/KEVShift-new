
import csv

with open("data/sample_scan.csv", "r") as file:
    reader = csv.DictReader(file)

    for row in reader:
        asset_name = row["asset_name"]
        cve_id = row["cve_id"]

        if not asset_name or not cve_id:
            print("Invalid row: Missing information")
        else:
            print("Valid row:", asset_name, cve_id)
