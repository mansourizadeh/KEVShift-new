
import csv
from pathlib import Path


def print_report(results):
    print("\nKEVShift Vulnerability Review")
    print("=" * 50)

    if not results:
        print("No changes detected.")
        return

    for result in results:
        print(f"Asset: {result['asset_name']}")
        print(f"CVE: {result['cve_id']}")
        print(f"Change: {result['change']}")
        print("-" * 50)


def export_report(results, file_path="data/kevshift_report.csv"):
    Path(file_path).parent.mkdir(parents=True, exist_ok=True)

    columns = ["asset_name", "cve_id", "change"]

    with open(file_path, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=columns)

        writer.writeheader()
        writer.writerows(results)

    print(f"Report exported to: {file_path}")
