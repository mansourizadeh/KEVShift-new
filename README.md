# KEVShift

KEVShift compares vulnerability scan findings with CISA's Known Exploited Vulnerabilities (KEV) catalog. It stores scan imports, dated KEV snapshots, and review results in SQLite, then displays the history and lets you download a CSV review report.

KEV inclusion means a vulnerability is known to be exploited in the wild. It does not confirm that an asset was exploited. A finding missing from a later scan is not proof that the vulnerability was fixed.

## Requirements

- Python 3.10 or newer
- Internet access when refreshing the CISA KEV catalog

## Install and run

From the project directory in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

The SQLite database is created at `data/kevshift.db` the first time the app starts. The application resolves this path from the project directory, so it works when Streamlit is launched from another working directory too.

## Scan CSV format

Upload a CSV with these exact column names:

| Column | Description | Example |
| --- | --- | --- |
| `asset_name` | Asset identifier | `Server-01` |
| `cve_id` | CVE identifier | `CVE-2024-12345` |
| `scan_date` | Scan date in `YYYY-MM-DD` format | `2026-11-23` |
| `status` | Finding status, `Open` or `Closed` | `Open` |

Example:

```csv
asset_name,cve_id,scan_date,status
Server-01,CVE-2024-12345,2026-11-23,Open
```

The importer rejects missing columns, empty values, invalid CVE identifiers, unsupported statuses, invalid dates, and duplicate asset/CVE pairs within one uploaded file. The database currently keeps one finding per asset/CVE per scan date; importing the same finding for the same date again is ignored.

## Review workflow

1. Use **Update CISA KEV** to save today's KEV snapshot. Updating again on the same date replaces that date's snapshot.
2. Upload and import vulnerability scan CSV files. At least two distinct scan dates are needed for comparison.
3. Save at least two KEV snapshots on distinct dates.
4. Select **Run Comparison**. KEVShift compares the two most recent scan dates and the two most recent KEV snapshot dates, saves the results, and shows the scan, snapshot, and review histories.
5. Download the review CSV from the results area.

The application stores the generated report as `data/kevshift_report.csv` and the database in `data/kevshift.db`.

## Run tests

```powershell
python -m pytest -v
```

The tests cover CSV validation, all change classifications, database reads and writes, same-day review replacement, transaction rollback, CISA client parsing, and report export.
