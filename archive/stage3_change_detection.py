
# Previous scan
previous_scan = [
    ("Web-Server-01", "CVE-2025-12345"),
    ("Database-01", "CVE-2024-45678")
]

# Latest scan
latest_scan = [
    ("Web-Server-01", "CVE-2025-12345"),
    ("Mail-Server-01", "CVE-2023-11111")
]

# Convert lists to sets
previous_findings = set(previous_scan)
latest_findings = set(latest_scan)

# Find missing findings
missing_findings = previous_findings - latest_findings

print("Not Observed in Latest Scan:")

for finding in missing_findings:
    print(finding)
