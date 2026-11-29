import csv
import io
import re
from datetime import date


REQUIRED_COLUMNS = [
    "asset_name",
    "cve_id",
    "scan_date",
    "status"
]

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")
DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}")


def import_scan_csv(file_source):
    """
    Read and validate a vulnerability scan CSV file.

    Returns a list of finding dictionaries. A CSV containing only
    the required header row is valid and returns an empty list.
    """

    content = file_source.read()

    # Convert uploaded binary content to text.
    if isinstance(content, bytes):
        try:
            content = content.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise ValueError(
                "The CSV file must use UTF-8 encoding."
            ) from error

    if not isinstance(content, str):
        raise ValueError("The uploaded file could not be read as text.")

    if not content.strip():
        raise ValueError("CSV file is empty.")

    # utf-8-sig removes a UTF-8 byte-order mark if one is present.
    text_file = io.StringIO(content)
    reader = csv.DictReader(text_file)

    if reader.fieldnames is None:
        raise ValueError("CSV file is empty.")

    # Remove accidental spaces around column names.
    reader.fieldnames = [
        name.strip() if name is not None else ""
        for name in reader.fieldnames
    ]

    if len(reader.fieldnames) != len(set(reader.fieldnames)):
        raise ValueError("CSV file contains duplicate column names.")

    missing_columns = [
        column for column in REQUIRED_COLUMNS
        if column not in reader.fieldnames
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    findings = []
    seen_findings = set()

    try:
        for row_number, row in enumerate(reader, start=2):

            # DictReader uses a None key when a row has more values
            # than the header. Such rows should not be accepted.
            if None in row:
                raise ValueError(
                    f"Too many values in row {row_number}."
                )

            finding = {
                column: (row.get(column) or "").strip()
                for column in REQUIRED_COLUMNS
            }

            if not all(finding.values()):
                raise ValueError(
                    f"Empty value found in row {row_number}."
                )

            # Normalize CVE IDs to uppercase for consistent matching.
            finding["cve_id"] = finding["cve_id"].upper()

            # Validate CVE ID.
            if not CVE_PATTERN.fullmatch(finding["cve_id"]):
                raise ValueError(
                    f"Invalid CVE ID in row {row_number}. "
                    "Expected a value such as CVE-2024-1234."
                )

            # Validate and normalize status.
            status = finding["status"].lower()

            if status not in ("open", "closed"):
                raise ValueError(
                    f"Invalid status in row {row_number}. "
                    "Use Open or Closed."
                )

            finding["status"] = status.capitalize()

            # Require the exact YYYY-MM-DD format and a real date.
            scan_date = finding["scan_date"]

            if not DATE_PATTERN.fullmatch(scan_date):
                raise ValueError(
                    f"Invalid scan date in row {row_number}. "
                    "Use exactly YYYY-MM-DD."
                )

            try:
                date.fromisoformat(scan_date)
            except ValueError as error:
                raise ValueError(
                    f"Invalid calendar date in row {row_number}. "
                    "Use a real date in YYYY-MM-DD format."
                ) from error

            # Reject duplicate asset/CVE pairs in the same CSV.
            finding_key = (
                finding["asset_name"],
                finding["cve_id"]
            )

            if finding_key in seen_findings:
                raise ValueError(
                    f"Duplicate finding in row {row_number}."
                )

            seen_findings.add(finding_key)
            findings.append(finding)

    except csv.Error as error:
        raise ValueError(
            f"Could not read the CSV file: {error}"
        ) from error

    # A header-only CSV is valid. It represents a scan with no findings.
    return findings
