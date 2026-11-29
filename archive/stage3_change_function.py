
def detect_changes(previous_scan, latest_scan,
                   previous_kev, latest_kev):

    results = []

    # Find findings missing from latest scan
    missing_findings = previous_scan - latest_scan

    for finding in missing_findings:
        results.append({
            "asset_name": finding[0],
            "cve_id": finding[1],
            "change": "Not Observed in Latest Scan"
        })

    # Check current findings
    for finding in latest_scan:

        asset_name = finding[0]
        cve_id = finding[1]

        if cve_id not in latest_kev:
            continue

        if finding in previous_scan and cve_id not in previous_kev:
            change = "Newly Added to KEV"
        else:
            change = "Still Present in KEV"

        results.append({
            "asset_name": asset_name,
            "cve_id": cve_id,
            "change": change
        })

    return results
