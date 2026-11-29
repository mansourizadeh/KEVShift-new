import csv
from pathlib import Path


REPORT_COLUMNS = [
    "previous_scan_date",
    "latest_scan_date",
    "previous_kev_snapshot_date",
    "latest_kev_snapshot_date",
    "report_status",
    "asset_name",
    "cve_id",
    "change"
]


def print_report(results, metadata=None):
    """Print a vulnerability review and its comparison dates."""

    metadata = metadata or {}

    print("\nKEVShift Vulnerability Review")
    print("=" * 50)

    if metadata:
        print(f"Previous scan: {metadata.get('previous_scan_date', 'Not provided')}")
        print(f"Latest scan: {metadata.get('latest_scan_date', 'Not provided')}")
        print(
            "Previous KEV snapshot: "
            f"{metadata.get('previous_kev_snapshot_date', 'Not provided')}"
        )
        print(
            "Latest KEV snapshot: "
            f"{metadata.get('latest_kev_snapshot_date', 'Not provided')}"
        )
        print("-" * 50)

    if not results:
        print("No changes detected.")
        return

    for result in results:
        print(f"Asset: {result['asset_name']}")
        print(f"CVE: {result['cve_id']}")
        print(f"Change: {result['change']}")
        print("-" * 50)


def export_report(
    results,
    file_path="data/kevshift_report.csv",
    metadata=None
):
    """
    Export review results to CSV.

    Metadata is repeated on each result row. If there are no results,
    one summary row is written so the new report still records the
    comparison dates and does not leave an older report in place.
    """

    metadata = metadata or {}
    results = list(results)

    report_metadata = {
        "previous_scan_date": metadata.get("previous_scan_date", ""),
        "latest_scan_date": metadata.get("latest_scan_date", ""),
        "previous_kev_snapshot_date": metadata.get(
            "previous_kev_snapshot_date", ""
        ),
        "latest_kev_snapshot_date": metadata.get(
            "latest_kev_snapshot_date", ""
        )
    }

    Path(file_path).parent.mkdir(parents=True, exist_ok=True)

    with open(
        file_path,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=REPORT_COLUMNS
        )

        writer.writeheader()

        if results:
            for result in results:
                row = {
                    **report_metadata,
                    "report_status": "Changes detected",
                    "asset_name": result.get("asset_name", ""),
                    "cve_id": result.get("cve_id", ""),
                    "change": result.get("change", "")
                }
                writer.writerow(row)

        else:
            # Write a summary row so an empty comparison is still
            # represented by a new, meaningful report.
            writer.writerow({
                **report_metadata,
                "report_status": "No changes detected",
                "asset_name": "",
                "cve_id": "",
                "change": ""
            })

    print(f"Report exported to: {file_path}")
    return Path(file_path)
