# KEVShift

KEVShift is a local dashboard that compares vulnerability scan findings with the CISA Known Exploited Vulnerabilities (KEV) catalog.

It stores scan imports, dated KEV snapshots, and review results in an SQLite database. It then displays the comparison history and allows users to download a CSV review report.

KEV inclusion means a vulnerability is known to be exploited in the wild. It does not confirm that an asset was exploited. Similarly, a finding missing from a later scan does not prove that the vulnerability was fixed.

## Requirements

- Python 3.11 or newer
- Internet access when refreshing the CISA KEV catalog

## Installation and running

Open PowerShell in the project directory and run:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

The SQLite database is created at `data/kevshift.db` when the application first starts. The application resolves this path relative to the project directory, so it also works when Streamlit is launched from another working directory.

## Scan CSV format

Upload a CSV file containing these exact column names:

| Column | Description | Example |
|---|---|---|
| `asset_name` | Asset identifier | `Server-01` |
| `cve_id` | CVE identifier | `CVE-2024-12345` |
| `scan_date` | Scan date in `YYYY-MM-DD` format | `2026-11-23` |
| `status` | Finding status: `Open` or `Closed` | `Open` |

Example:

```csv
asset_name,cve_id,scan_date,status
Server-01,CVE-2024-12345,2026-11-23,Open
```

The CSV importer validates the uploaded data. It rejects missing columns, empty values, invalid CVE identifiers, unsupported statuses, invalid dates, and duplicate asset/CVE pairs within the same file.

Each scan date can be imported only once. If a scan date already exists in the database, the application rejects another import for that date.

A CSV containing only the required column headers can also represent a scan with zero findings.

## Review workflow

1. **Update the CISA KEV catalog.** Use the Update CISA KEV option to retrieve and save the current catalog as a dated snapshot. Updating again on the same date replaces that date's snapshot.

2. **Import scan results.** Upload vulnerability scan CSV files. Each scan must have a distinct scan date. At least two scan dates are needed to compare scan history.

3. **Run the comparison.** KEVShift compares the two most recent scan dates.

4. **Select the relevant KEV snapshots.** For each scan date, the application uses the latest available KEV snapshot whose date is on or before that scan date. This allows the comparison to use historical KEV information rather than automatically applying today's catalog to older scans.

5. **Review the results.** KEVShift saves and displays the comparison results, along with scan history, KEV snapshot history, and review history.

If no eligible KEV snapshot exists for a scan date, the application cannot perform that comparison. If both scans use the same KEV snapshot, the application displays a warning.

6. **Download the report.** Download the generated CSV review report from the results area.

The application stores its database at `data/kevshift.db` and its generated report at `data/kevshift_report.csv`.

## Review history behavior

KEVShift replaces the saved review results when another comparison is
run on the same review date.

If a comparison detects no changes, the previous results for that
review date are removed and no individual review-result rows are saved.
The CSV report still records "No changes detected" for that comparison.

## Sample report and database

The file `data/kevshift_report.csv` is an example report generated
from a previously populated KEVShift database.

The SQLite database (`data/kevshift.db`) is not included in the Git
repository.

Therefore, a fresh installation does not automatically contain the
historical scans and KEV snapshots used to generate the committed
example report.

To reproduce a historical comparison, the required scan records and
historical KEV snapshots must first be available in the local database.


## Run tests

To run the automated tests, execute:

```powershell
python -m pytest -v
```

The tests cover:

- CSV validation and error handling
- Vulnerability change classifications
- Database reads and writes
- Duplicate scan-date handling
- Transaction rollback
- CISA KEV response parsing and error handling
- Review-result replacement
- CSV report generation and export

## Project limitations

- KEVShift does not perform vulnerability scanning. It processes scan results supplied through CSV files.
- KEV inclusion does not prove that an asset has been compromised.
- A finding missing from a later scan does not prove remediation.
- The accuracy of historical comparisons depends on the scan data and KEV snapshots available in the database.
- The application currently uses SQLite for local data storage.
