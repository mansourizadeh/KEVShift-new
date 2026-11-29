
def detect_changes(previous_scan, latest_scan,
                   previous_kev, latest_kev):

    results = []

    # 1. Create sets of all previous and latest findings.
    # Each finding is identified by its asset name and CVE ID.

    previous_findings = {
        (asset, cve)
        for asset, cve, status in previous_scan
    }

    latest_findings = {
        (asset, cve)
        for asset, cve, status in latest_scan
    }

    # 2. Identify vulnerabilities that were previously open.

    previous_open_findings = {
        (asset, cve)
        for asset, cve, status in previous_scan
        if status.strip().lower() == "open"
    }

    # 3. Find previously open vulnerabilities
    # that are missing from the latest scan.

    missing_findings = (
        previous_open_findings - latest_findings
    )

    for asset_name, cve_id in sorted(missing_findings):

        results.append({
            "asset_name": asset_name,
            "cve_id": cve_id,
            "change": "Not Observed in Latest Scan"
        })

    # 4. Examine every finding in the latest scan.

    for asset_name, cve_id, status in sorted(latest_scan):

        finding = (asset_name, cve_id)

        normalized_status = status.strip().lower()

        # Check whether a previously open finding
        # is now marked as closed.

        if (
            normalized_status == "closed"
            and finding in previous_open_findings
        ):

            results.append({
                "asset_name": asset_name,
                "cve_id": cve_id,
                "change": "Closed"
            })

            continue

        # Only open vulnerabilities are checked against KEV.

        if normalized_status != "open":
            continue

        # Ignore vulnerabilities that are not in
        # the latest CISA KEV snapshot.

        if cve_id not in latest_kev:
            continue

        # 5. Determine the type of change.

        if finding in previous_findings:

            if cve_id not in previous_kev:

                change = "Newly Added to KEV"

            else:

                change = "Still Present in KEV"

        else:

            change = "New Finding in KEV"

        # 6. Add the detected change to the results.

        results.append({
            "asset_name": asset_name,
            "cve_id": cve_id,
            "change": change
        })

    return results
