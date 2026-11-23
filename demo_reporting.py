
from reporting import print_report, export_report

sample_results = [
    {
        "asset_name": "Web-Server-01",
        "cve_id": "CVE-2025-12345",
        "change": "Newly Added to KEV"
    },
    {
        "asset_name": "Database-01",
        "cve_id": "CVE-2024-45678",
        "change": "Still Present in KEV"
    },
    {
        "asset_name": "Mail-Server-01",
        "cve_id": "CVE-2023-11111",
        "change": "Not Observed in Latest Scan"
    }
]

print_report(sample_results)

export_report(sample_results)
