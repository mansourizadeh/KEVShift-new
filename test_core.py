import csv
import io
import sqlite3

import pytest
import requests

import database
import kev_client
from change_detector import detect_changes
from csv_importer import import_scan_csv
from kev_client import fetch_kev_catalog
from reporting import export_report


VALID_HEADER = "asset_name,cve_id,scan_date,status\n"
VALID_ROW = "Server-01,CVE-2024-12345,2026-11-23,Open\n"


# --------------------------------------------------
# CSV importer tests
# --------------------------------------------------

def test_csv_import():
    findings = import_scan_csv(io.StringIO(VALID_HEADER + VALID_ROW))

    assert len(findings) == 1
    assert findings[0] == {
        "asset_name": "Server-01",
        "cve_id": "CVE-2024-12345",
        "scan_date": "2026-11-23",
        "status": "Open"
    }


def test_csv_header_only_returns_empty_list():
    assert import_scan_csv(io.StringIO(VALID_HEADER)) == []


def test_csv_empty_file_is_rejected():
    with pytest.raises(ValueError, match="empty"):
        import_scan_csv(io.StringIO(""))


def test_csv_rejects_missing_columns():
    csv_data = io.StringIO(
        "asset_name,cve_id,scan_date\n"
        "Server-01,CVE-2024-12345,2026-11-23\n"
    )

    with pytest.raises(ValueError, match="Missing required columns"):
        import_scan_csv(csv_data)


def test_csv_rejects_duplicate_column_names():
    csv_data = io.StringIO(
        "asset_name,cve_id,scan_date,status,status\n"
        "Server-01,CVE-2024-12345,2026-11-23,Open,Open\n"
    )

    with pytest.raises(ValueError, match="duplicate column"):
        import_scan_csv(csv_data)


def test_csv_rejects_invalid_cve():
    csv_data = io.StringIO(
        VALID_HEADER + "Server-01,CVE-ABC,2026-11-23,Open\n"
    )

    with pytest.raises(ValueError, match="Invalid CVE"):
        import_scan_csv(csv_data)


def test_csv_normalizes_lowercase_cve_and_status():
    csv_data = io.StringIO(
        VALID_HEADER + "Server-01,cve-2024-12345,2026-11-23,open\n"
    )

    findings = import_scan_csv(csv_data)

    assert findings[0]["cve_id"] == "CVE-2024-12345"
    assert findings[0]["status"] == "Open"


@pytest.mark.parametrize("status", ["Pending", "Fixed", "Unknown"])
def test_csv_rejects_invalid_status(status):
    csv_data = io.StringIO(
        VALID_HEADER
        + f"Server-01,CVE-2024-12345,2026-11-23,{status}\n"
    )

    with pytest.raises(ValueError, match="Invalid status"):
        import_scan_csv(csv_data)


@pytest.mark.parametrize(
    "scan_date",
    [
        "2026-2-03",
        "03-02-2026",
        "2026/02/03",
        "2026-02-30",
        "2026-13-01",
    ]
)
def test_csv_rejects_invalid_dates(scan_date):
    csv_data = io.StringIO(
        VALID_HEADER
        + f"Server-01,CVE-2024-12345,{scan_date},Open\n"
    )

    with pytest.raises(ValueError, match="date"):
        import_scan_csv(csv_data)


def test_csv_rejects_duplicate_findings():
    csv_data = io.StringIO(
        VALID_HEADER
        + "Server-01,CVE-2024-12345,2026-11-23,Open\n"
        + "Server-01,CVE-2024-12345,2026-11-23,Closed\n"
    )

    with pytest.raises(ValueError, match="Duplicate finding"):
        import_scan_csv(csv_data)


def test_csv_rejects_rows_with_extra_values():
    csv_data = io.StringIO(
        VALID_HEADER
        + "Server-01,CVE-2024-12345,2026-11-23,Open,unexpected\n"
    )

    with pytest.raises(ValueError, match="Too many values"):
        import_scan_csv(csv_data)


# --------------------------------------------------
# Database tests
# --------------------------------------------------

@pytest.fixture
def test_database(monkeypatch, tmp_path):
    monkeypatch.setattr(
        database,
        "DATABASE_PATH",
        tmp_path / "test.db"
    )
    database.init_db()
    return database.DATABASE_PATH


def sample_finding(
    scan_date="2026-11-23",
    asset_name="Server-01",
    cve_id="CVE-2024-12345",
    status="Open"
):
    return {
        "scan_date": scan_date,
        "asset_name": asset_name,
        "cve_id": cve_id,
        "status": status
    }


def test_database_saves_and_reads_scan(test_database):
    database.save_scan_run(
        "2026-11-23",
        [sample_finding()],
        "scan.csv"
    )

    scans = database.get_scan_history()

    assert len(scans) == 1
    assert scans[0] == (
        "2026-11-23",
        "Server-01",
        "CVE-2024-12345",
        "Open"
    )


def test_database_records_scan_with_zero_findings(test_database):
    database.save_scan_run(
        "2026-11-23",
        [],
        "empty_scan.csv"
    )

    assert database.scan_date_exists("2026-11-23")
    assert database.get_scan_history() == []

    scan_runs = database.get_scan_runs_history()
    assert len(scan_runs) == 1
    assert scan_runs[0][0] == "2026-11-23"
    assert scan_runs[0][2] == 0


def test_database_rejects_duplicate_scan_date(test_database):
    database.save_scan_run(
        "2026-11-23",
        [sample_finding()]
    )

    with pytest.raises(ValueError, match="already been imported"):
        database.save_scan_run(
            "2026-11-23",
            [sample_finding(cve_id="CVE-2025-11111")]
        )


def test_database_rejects_finding_with_different_scan_date(test_database):
    with pytest.raises(ValueError, match="selected scan date"):
        database.save_scan_run(
            "2026-11-23",
            [sample_finding(scan_date="2026-11-22")]
        )

    assert not database.scan_date_exists("2026-11-23")


def test_database_legacy_import_helper(test_database):
    database.save_scan_findings([sample_finding()])

    assert len(database.get_scan_history()) == 1
    assert database.scan_date_exists("2026-11-23")


def test_database_migrates_old_scan_runs_table(monkeypatch, tmp_path):
    db_path = tmp_path / "legacy.db"
    monkeypatch.setattr(database, "DATABASE_PATH", db_path)

    # Create the previous database schema and insert old records.
    with sqlite3.connect(db_path) as connection:
        connection.execute("""
            CREATE TABLE scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_date TEXT NOT NULL,
                asset_name TEXT NOT NULL,
                cve_id TEXT NOT NULL,
                status TEXT
            )
        """)
        connection.execute("""
            CREATE UNIQUE INDEX unique_scan_finding
            ON scan_runs (scan_date, asset_name, cve_id)
        """)
        connection.execute("""
            INSERT INTO scan_runs (
                scan_date, asset_name, cve_id, status
            )
            VALUES (?, ?, ?, ?)
        """, (
            "2026-11-23",
            "Server-01",
            "CVE-2024-12345",
            "Open"
        ))

    database.init_db()

    assert database.get_scan_history() == [
        (
            "2026-11-23",
            "Server-01",
            "CVE-2024-12345",
            "Open"
        )
    ]

    scan_runs = database.get_scan_runs_history()
    assert len(scan_runs) == 1
    assert scan_runs[0][0] == "2026-11-23"
    assert scan_runs[0][2] == 1


def test_kev_snapshot_save_and_deduplicate(test_database):
    database.save_kev_snapshot(
        "2026-11-23",
        {"CVE-2024-12345", "CVE-2025-11111", "CVE-2024-12345"}
    )

    history = database.get_kev_history()

    assert len(history) == 2


def test_kev_snapshot_replaces_same_day_snapshot(test_database):
    database.save_kev_snapshot(
        "2026-11-23",
        {"CVE-2024-12345", "CVE-2025-11111"}
    )
    database.save_kev_snapshot(
        "2026-11-23",
        {"CVE-2026-22222"}
    )

    assert database.get_kev_history() == [
        ("2026-11-23", "CVE-2026-22222")
    ]


def test_review_history_replaces_same_day_results(test_database):
    database.save_review_results([
        {
            "asset_name": "Server-01",
            "cve_id": "CVE-2024-12345",
            "change": "New Finding in KEV"
        }
    ], "2026-11-23")

    database.save_review_results([
        {
            "asset_name": "Server-02",
            "cve_id": "CVE-2025-11111",
            "change": "Still Present in KEV"
        }
    ], "2026-11-23")

    assert database.get_review_history() == [
        (
            "2026-11-23",
            "Server-02",
            "CVE-2025-11111",
            "Still Present in KEV"
        )
    ]


def test_review_history_rolls_back_on_error(test_database):
    original_result = {
        "asset_name": "Server-01",
        "cve_id": "CVE-2024-12345",
        "change": "New Finding in KEV"
    }
    database.save_review_results([original_result], "2026-11-23")

    with pytest.raises(KeyError):
        database.save_review_results([
            {
                "asset_name": "Server-02",
                "cve_id": "CVE-2025-11111",
                "change": "Still Present in KEV"
            },
            {
                "asset_name": "Server-03",
                "cve_id": "CVE-2026-22222"
            }
        ], "2026-11-23")

    assert database.get_review_history() == [
        (
            "2026-11-23",
            "Server-01",
            "CVE-2024-12345",
            "New Finding in KEV"
        )
    ]


# --------------------------------------------------
# Change detector tests
# --------------------------------------------------

def test_change_detector_newly_added_to_kev():
    previous_scan = {
        ("Server-01", "CVE-2024-12345", "Open")
    }
    latest_scan = {
        ("Server-01", "CVE-2024-12345", "Open")
    }

    results = detect_changes(
        previous_scan,
        latest_scan,
        set(),
        {"CVE-2024-12345"}
    )

    assert len(results) == 1
    assert results[0]["change"] == "Newly Added to KEV"


def test_still_present_in_kev():
    scan = {("Server-01", "CVE-2024-12345", "Open")}

    results = detect_changes(
        scan,
        scan,
        {"CVE-2024-12345"},
        {"CVE-2024-12345"}
    )

    assert len(results) == 1
    assert results[0]["change"] == "Still Present in KEV"


def test_not_observed_in_latest_scan():
    previous_scan = {
        ("Server-01", "CVE-2024-12345", "Open")
    }

    results = detect_changes(
        previous_scan,
        set(),
        set(),
        set()
    )

    assert len(results) == 1
    assert results[0]["change"] == "Not Observed in Latest Scan"


def test_closed_finding():
    previous_scan = {
        ("Server-01", "CVE-2024-12345", "Open")
    }
    latest_scan = {
        ("Server-01", "CVE-2024-12345", "Closed")
    }

    results = detect_changes(
        previous_scan,
        latest_scan,
        set(),
        set()
    )

    assert len(results) == 1
    assert results[0]["change"] == "Closed"


def test_new_finding_in_kev():
    latest_scan = {
        ("Server-02", "CVE-2024-12345", "Open")
    }

    results = detect_changes(
        set(),
        latest_scan,
        set(),
        {"CVE-2024-12345"}
    )

    assert len(results) == 1
    assert results[0]["change"] == "New Finding in KEV"


# --------------------------------------------------
# CISA KEV client tests
# --------------------------------------------------

class FakeResponse:
    def __init__(self, data=None, status_error=None, json_error=None):
        self.data = data
        self.status_error = status_error
        self.json_error = json_error

    def raise_for_status(self):
        if self.status_error:
            raise self.status_error

    def json(self):
        if self.json_error:
            raise self.json_error
        return self.data


def test_kev_client_returns_cve_set(monkeypatch):
    def fake_get(*args, **kwargs):
        return FakeResponse({
            "vulnerabilities": [
                {"cveID": "CVE-2024-12345"},
                {"cveID": "CVE-2025-11111"},
                {"cveID": "CVE-2024-12345"}
            ]
        })

    monkeypatch.setattr(kev_client.requests, "get", fake_get)

    results = fetch_kev_catalog()

    assert results == {"CVE-2024-12345", "CVE-2025-11111"}


@pytest.mark.parametrize(
    "data",
    [
        [],
        None,
        "not a dictionary",
        {},
        {"vulnerabilities": "not a list"},
        {"vulnerabilities": [None]},
        {"vulnerabilities": [{}]},
        {"vulnerabilities": [{"cveID": "not-a-cve"}]},
    ]
)
def test_kev_client_rejects_invalid_data(monkeypatch, data):
    monkeypatch.setattr(
        kev_client.requests,
        "get",
        lambda *args, **kwargs: FakeResponse(data)
    )

    with pytest.raises(ValueError):
        fetch_kev_catalog()


def test_kev_client_rejects_invalid_json(monkeypatch):
    monkeypatch.setattr(
        kev_client.requests,
        "get",
        lambda *args, **kwargs: FakeResponse(
            json_error=ValueError("invalid JSON")
        )
    )

    with pytest.raises(ValueError, match="not valid JSON"):
        fetch_kev_catalog()


def test_kev_client_handles_timeout(monkeypatch):
    def fake_get(*args, **kwargs):
        raise requests.exceptions.Timeout()

    monkeypatch.setattr(kev_client.requests, "get", fake_get)

    with pytest.raises(ConnectionError, match="timed out"):
        fetch_kev_catalog()


def test_kev_client_handles_http_error(monkeypatch):
    response = requests.Response()
    response.status_code = 503
    http_error = requests.exceptions.HTTPError(response=response)

    monkeypatch.setattr(
        kev_client.requests,
        "get",
        lambda *args, **kwargs: FakeResponse(status_error=http_error)
    )

    with pytest.raises(ConnectionError, match="HTTP error: 503"):
        fetch_kev_catalog()


# --------------------------------------------------
# Report export tests
# --------------------------------------------------

def test_report_export_includes_results_and_metadata(tmp_path):
    results = [{
        "asset_name": "Server-01",
        "cve_id": "CVE-2024-12345",
        "change": "Newly Added to KEV"
    }]
    metadata = {
        "previous_scan_date": "2026-11-20",
        "latest_scan_date": "2026-11-23",
        "previous_kev_snapshot_date": "2026-11-19",
        "latest_kev_snapshot_date": "2026-11-22"
    }

    report_path = tmp_path / "report.csv"
    export_report(results, str(report_path), metadata)

    with report_path.open(
        newline="",
        encoding="utf-8-sig"
    ) as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["asset_name"] == "Server-01"
    assert rows[0]["previous_scan_date"] == "2026-11-20"
    assert rows[0]["latest_scan_date"] == "2026-11-23"
    assert rows[0]["report_status"] == "Changes detected"


def test_empty_report_replaces_old_report_and_records_no_changes(tmp_path):
    report_path = tmp_path / "report.csv"

    # Put stale content in the destination first.
    report_path.write_text(
        "old report content",
        encoding="utf-8"
    )

    metadata = {
        "previous_scan_date": "2026-11-20",
        "latest_scan_date": "2026-11-23",
        "previous_kev_snapshot_date": "2026-11-19",
        "latest_kev_snapshot_date": "2026-11-22"
    }

    export_report([], str(report_path), metadata)

    with report_path.open(
        newline="",
        encoding="utf-8-sig"
    ) as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["report_status"] == "No changes detected"
    assert rows[0]["previous_scan_date"] == "2026-11-20"
    assert rows[0]["latest_scan_date"] == "2026-11-23"
    assert "old report content" not in report_path.read_text(
        encoding="utf-8-sig"
    )
