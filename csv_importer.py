import csv
import io
from datetime import datetime
import re

REQUIRED_COLUMNS = [
    "asset_name",
    "cve_id",
    "scan_date",
    "status"
]


def import_scan_csv(file_source):

    content = file_source.read()

    # Convert binary data to text
    if isinstance(content, bytes):
        content = content.decode("utf-8-sig")

    # Make the content readable by DictReader
    text_file = io.StringIO(content)

    reader = csv.DictReader(text_file)

    if reader.fieldnames is None:
        raise ValueError("CSV file is empty.")

    missing_columns = [
        column for column in REQUIRED_COLUMNS
        if column not in reader.fieldnames
    ]

    if missing_columns:
        raise ValueError(
            f"Missing columns: {missing_columns}"
        )

    findings = []
    seen_findings = set()

    for row_number, row in enumerate(reader, start=2):

        finding = {
            column: (row.get(column) or "").strip()
            for column in REQUIRED_COLUMNS
        }

        if not all(finding.values()):
            raise ValueError(
                f"Empty value found in row {row_number}."
            )

        # Validate CVE ID
        if not re.fullmatch(
            r"CVE-\d{4}-\d{4,}",
            finding["cve_id"]
        ):
            raise ValueError(
                f"Invalid CVE ID in row {row_number}."
            )

        # Validate status
        if finding["status"].lower() not in ["open", "closed"]:
            raise ValueError(
                f"Invalid status in row {row_number}. "
                "Use Open or Closed."
            )

        # Check for duplicate findings
        finding_key = (
            finding["asset_name"],
            finding["cve_id"]
        )

        if finding_key in seen_findings:
            raise ValueError(
                f"Duplicate finding in row {row_number}."
            )

        seen_findings.add(finding_key)

        # Validate scan date
        try:
            datetime.strptime(
                finding["scan_date"], "%Y-%m-%d"
            )
        except ValueError:
            raise ValueError(
                f"Invalid scan date in row {row_number}. "
                "Use YYYY-MM-DD."
            )

        findings.append(finding)

    return findings