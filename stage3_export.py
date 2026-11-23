
import csv
import requests

# Get KEV data
url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

response = requests.get(url, timeout=30)
response.raise_for_status()

data = response.json()

# Create KEV list
kev_cves = []

for vulnerability in data["vulnerabilities"]:
    kev_cves.append(vulnerability["cveID"])

# Compare scan results
results = []

with open("data/sample_scan.csv", "r", encoding="utf-8-sig") as file:
    reader = csv.DictReader(file)

    for row in reader:
        cve_id = row["cve_id"]
        asset_name = row["asset_name"]

        if cve_id in kev_cves:
            result = "Found in KEV"
        else:
            result = "Not found in KEV"

        results.append({
            "asset_name": asset_name,
            "cve_id": cve_id,
            "status": row["status"],
            "kev_status": result
        })

# Save results
with open("data/kev_results.csv", "w", newline="", encoding="utf-8") as file:
    fieldnames = [
        "asset_name",
        "cve_id",
        "status",
        "kev_status"
    ]

    writer = csv.DictWriter(file, fieldnames=fieldnames)

    writer.writeheader()
    writer.writerows(results)

print("Results saved successfully!")
