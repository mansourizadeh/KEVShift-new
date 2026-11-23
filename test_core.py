
import io
import sqlite3

import database
from csv_importer import import_scan_csv
from change_detector import detect_changes
from kev_client import fetch_kev_catalog
from reporting import export_report


def test_csv_import():
    csv_data = io.StringIO(
        "asset_name,cve_id,scan_date,status\n"
        "Server-01,CVE-2024-12345,2026-11-23,Open\n"
    )

    findings = import_scan_csv(csv_data)

    assert len(findings) == 1
    assert findings[0]["asset_name"] == "Server-01"


def test_csv_rejects_invalid_cve():
    csv_data = io.StringIO(
        "asset_name,cve_id,scan_date,status\n"
        "Server-01,CVE-ABC,2026-11-23,Open\n"
    )

    try:
        import_scan_csv(csv_data)
    except ValueError:
        return

    assert False, "Invalid CVE should be rejected"


def test_change_detector():
    previous_scan = {
        ("Server-01", "CVE-2024-12345", "Open")
    }

    latest_scan = {
        ("Server-01", "CVE-2024-12345", "Open")
    }

    previous_kev = set()
    latest_kev = {"CVE-2024-12345"}

    results = detect_changes(
        previous_scan,
        latest_scan,
        previous_kev,
        latest_kev
    )

    assert results[0]["change"] == "Newly Added to KEV"


def test_database_save_and_read(monkeypatch, tmp_path):
    monkeypatch.setattr(
        database,
        "DATABASE_PATH",
        tmp_path / "test.db"
    )

    database.init_db()

    findings = [
        {
            "scan_date": "2026-11-23",
            "asset_name": "Server-01",
            "cve_id": "CVE-2024-12345",
            "status": "Open"
        }
    ]

    database.save_scan_findings(findings)

    scans = database.get_scan_history()

    assert len(scans) == 1
    assert scans[0][1] == "Server-01"


def test_kev_snapshot_save(monkeypatch, tmp_path):
    monkeypatch.setattr(
        database,
        "DATABASE_PATH",
        tmp_path / "test.db"
    )

    database.init_db()

    kev_cves = {"CVE-2024-12345", "CVE-2025-11111"}

    database.save_kev_snapshot("2026-11-23", kev_cves)

    history = database.get_kev_history()

    assert len(history) == 2


def test_report_export(tmp_path):
    results = [
        {
            "asset_name": "Server-01",
            "cve_id": "CVE-2024-12345",
            "change": "Newly Added to KEV"
        }
    ]

    report_path = tmp_path / "report.csv"

    export_report(results, str(report_path))

    assert report_path.exists()

    content = report_path.read_text(encoding="utf-8-sig")

    assert "Server-01" in content
    assert "CVE-2024-12345" in content


def test_kev_client(monkeypatch):
    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {
                "vulnerabilities": [
                    {"cveID": "CVE-2024-12345"},
                    {"cveID": "CVE-2025-11111"}
                ]
            }

    def fake_get(*args, **kwargs):
        return FakeResponse()

    monkeypatch.setattr("kev_client.requests.get", fake_get)

    results = fetch_kev_catalog()

    assert "CVE-2024-12345" in results
    assert len(results) == 2
