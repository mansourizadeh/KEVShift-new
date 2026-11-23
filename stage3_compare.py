
import csv
import requests

# Get KEV data from CISA
url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

response = requests.get(url, timeout=30)
data = response.json()

# Create a list of KEV CVE IDs
kev_cves = []

for vulnerability in data["vulnerabilities"]:
    kev_cves.append(vulnerability["cveID"])

print("Total KEV CVEs:", len(kev_cves))

# Read scan results
with open("data/sample_scan.csv", "r") as file:
    reader = csv.DictReader(file)

    for row in reader:
        cve_id = row["cve_id"]
        asset_name = row["asset_name"]

        if cve_id in kev_cves:
            print(asset_name, cve_id, "Found in KEV")
        else:
            print(asset_name, cve_id, "Not found in KEV")
