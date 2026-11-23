def detect_changes(previous_scan, latest_scan,
                  previous_kev, latest_kev):

    results = []

    # Convert scans to sets of (asset, cve)
    previous_findings = {
        (asset, cve) for asset, cve, status in previous_scan
    }
    previous_open_findings = {
    (asset, cve)
    for asset, cve, status in previous_scan
    if status.lower() == "open"
    }
    latest_findings = {
        (asset, cve) for asset, cve, status in latest_scan
    }

    # 1. Find vulnerabilities missing from the latest scan
    missing_findings = previous_open_findings - latest_findings

    for asset_name, cve_id in missing_findings:
        results.append({
            "asset_name": asset_name,
            "cve_id": cve_id,
            "change": "Not Observed in Latest Scan"
        })

    # 2. Check findings in the latest scan
    for asset_name, cve_id, status in latest_scan:

        # Closed findings should not be treated as open vulnerabilities
        if status.lower() == "closed" and (asset_name, cve_id) in previous_findings:
            results.append({
                "asset_name": asset_name,
                "cve_id": cve_id,
                "change": "Closed"
            })
            continue

        # Only Open findings are checked against KEV
        if status.lower() != "open":
            continue

        if cve_id not in latest_kev:
            continue

        finding = (asset_name, cve_id)

        if finding in previous_findings and cve_id not in previous_kev:
            change = "Newly Added to KEV"

        elif finding in previous_findings and cve_id in previous_kev:
            change = "Still Present in KEV"

        else:
            change = "New Finding in KEV"

        results.append({
            "asset_name": asset_name,
            "cve_id": cve_id,
            "change": change
        })

    return results
