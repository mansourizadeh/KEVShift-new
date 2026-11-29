
import csv
from pathlib import Path


# --------------------------------------------------
# CSV report configuration
# --------------------------------------------------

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


# --------------------------------------------------
# Export review results
# --------------------------------------------------

def export_report(
    results,
    file_path="data/kevshift_report.csv",
    metadata=None
):
    """
    Export review results to a CSV file.

    If no changes are detected, write a summary row
    containing the comparison dates.
    """

    metadata = metadata or {}
    results = list(results)

    # Prepare comparison metadata.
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

    # Create the output directory if it does not exist.
    Path(file_path).parent.mkdir(parents=True, exist_ok=True)

    # Open the CSV file and write the column headers.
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

            # Write one row for each detected change.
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

            # Write a summary row when no changes are detected.
            writer.writerow({
                **report_metadata,
                "report_status": "No changes detected",
                "asset_name": "",
                "cve_id": "",
                "change": ""
            })

    print(f"Report exported to: {file_path}")

    return Path(file_path)
