
# Previous scan
previous_scan = {
    ("Web-Server-01", "CVE-2025-12345"),
    ("Database-01", "CVE-2024-45678"),
    ("Mail-Server-01", "CVE-2023-11111")
}

# Latest scan
latest_scan = {
    ("Web-Server-01", "CVE-2025-12345"),
    ("Database-01", "CVE-2024-45678")
}

# Previous KEV catalog
previous_kev = {
    "CVE-2024-45678"
}

# Latest KEV catalog
latest_kev = {
    "CVE-2024-45678",
    "CVE-2025-12345"
}

# Check findings missing from latest scan
missing_findings = previous_scan - latest_scan

for finding in missing_findings:
    print(finding, "Not Observed in Latest Scan")

# Check current findings
for finding in latest_scan:

    asset_name = finding[0]
    cve_id = finding[1]

    if cve_id in latest_kev and cve_id not in previous_kev:
        print(asset_name, cve_id, "Newly Added to KEV")

    elif cve_id in latest_kev:
        print(asset_name, cve_id, "Still Present in KEV")
