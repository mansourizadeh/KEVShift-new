
import sqlite3
from contextlib import closing
from pathlib import Path


# --------------------------------------------------
# Database configuration
# --------------------------------------------------

DATABASE_PATH = (
    Path(__file__).resolve().parent
    / "data"
    / "kevshift.db"
)


# --------------------------------------------------
# Database connection
# --------------------------------------------------

def get_connection():
    """Create the database folder and return a SQLite connection."""

    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=10
    )

    # Enable foreign-key enforcement for this connection.
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


# --------------------------------------------------
# Database helpers
# --------------------------------------------------

def _table_columns(cursor, table_name):
    """Return the column names of an existing table."""

    cursor.execute(f"PRAGMA table_info({table_name})")
    return {row[1] for row in cursor.fetchall()}


def _create_tables(cursor):
    """Create the current database tables."""

    # One row represents one complete scan execution.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_date TEXT NOT NULL UNIQUE,
            imported_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            finding_count INTEGER NOT NULL DEFAULT 0,
            source_filename TEXT
        )
    """)

    # Individual findings belong to a scan date.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_date TEXT NOT NULL,
            asset_name TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            status TEXT NOT NULL,
            UNIQUE (scan_date, asset_name, cve_id),
            FOREIGN KEY (scan_date)
                REFERENCES scan_runs (scan_date)
                ON DELETE CASCADE
        )
    """)

    # Store historical CISA KEV snapshots.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS kev_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            snapshot_date TEXT NOT NULL,
            cve_id TEXT NOT NULL
        )
    """)

    # Store vulnerability review results.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS review_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            review_date TEXT NOT NULL,
            asset_name TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            change_type TEXT NOT NULL
        )
    """)


# --------------------------------------------------
# Initialize and migrate database
# --------------------------------------------------

def init_db():
    """
    Create the current database structure.

    If the older version of the project is detected, move its
    scan findings into scan_findings and create one scan_runs
    record for each scan date.
    """

    with closing(get_connection()) as connection:
        with connection:
            cursor = connection.cursor()

            old_columns = _table_columns(cursor, "scan_runs")

            # The old scan_runs table stored findings directly.
            is_old_schema = (
                bool(old_columns)
                and {"scan_date", "asset_name", "cve_id", "status"}
                .issubset(old_columns)
            )

            if is_old_schema:
                # Drop the old index first so its name can be reused.
                cursor.execute("""
                    DROP INDEX IF EXISTS unique_scan_finding
                """)

                cursor.execute("""
                    ALTER TABLE scan_runs
                    RENAME TO scan_runs_old
                """)

                _create_tables(cursor)

                # Create one scan execution record for each old scan date.
                cursor.execute("""
                    INSERT INTO scan_runs (
                        scan_date,
                        finding_count,
                        source_filename
                    )
                    SELECT
                        scan_date,
                        COUNT(*),
                        'migrated from previous database'
                    FROM scan_runs_old
                    GROUP BY scan_date
                """)

                # Copy the old findings into the new findings table.
                cursor.execute("""
                    INSERT INTO scan_findings (
                        scan_date,
                        asset_name,
                        cve_id,
                        status
                    )
                    SELECT
                        scan_date,
                        asset_name,
                        cve_id,
                        COALESCE(status, '')
                    FROM scan_runs_old
                """)

                cursor.execute("DROP TABLE scan_runs_old")

            else:
                # Fresh database or database already using the new schema.
                _create_tables(cursor)

            # Ensure the unique constraint exists for findings.
            cursor.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS unique_scan_finding
                ON scan_findings (scan_date, asset_name, cve_id)
            """)


# --------------------------------------------------
# Check whether a scan date already exists
# --------------------------------------------------

def scan_date_exists(scan_date):
    """Return True if a scan has already been imported for this date."""

    with closing(get_connection()) as connection:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT 1
            FROM scan_runs
            WHERE scan_date = ?
            LIMIT 1
        """, (scan_date,))

        return cursor.fetchone() is not None


# --------------------------------------------------
# Save one complete scan execution
# --------------------------------------------------

def save_scan_run(scan_date, findings, source_filename=None):
    """
    Save a scan and all its findings in one transaction.

    An empty findings list is valid: the scan execution is still saved.
    Duplicate scan dates are rejected.
    """

    findings = list(findings)

    with closing(get_connection()) as connection:
        with connection:
            cursor = connection.cursor()

            cursor.execute("""
                SELECT 1
                FROM scan_runs
                WHERE scan_date = ?
                LIMIT 1
            """, (scan_date,))

            if cursor.fetchone() is not None:
                raise ValueError(
                    f"A scan for {scan_date} has already been imported."
                )

            # Validate all findings before inserting anything.
            for finding in findings:
                required_fields = {
                    "scan_date",
                    "asset_name",
                    "cve_id",
                    "status"
                }

                if not required_fields.issubset(finding):
                    raise ValueError(
                        "A finding is missing one or more required fields."
                    )

                if finding["scan_date"] != scan_date:
                    raise ValueError(
                        "All findings must have the selected scan date."
                    )

            # Save the scan execution.
            cursor.execute("""
                INSERT INTO scan_runs (
                    scan_date,
                    finding_count,
                    source_filename
                )
                VALUES (?, ?, ?)
            """, (
                scan_date,
                len(findings),
                source_filename
            ))

            # Save its individual findings.
            for finding in findings:
                cursor.execute("""
                    INSERT INTO scan_findings (
                        scan_date,
                        asset_name,
                        cve_id,
                        status
                    )
                    VALUES (?, ?, ?, ?)
                """, (
                    scan_date,
                    finding["asset_name"],
                    finding["cve_id"],
                    finding["status"]
                ))


# --------------------------------------------------
# Read scan history
# --------------------------------------------------

def get_scan_history():
    """Return individual findings in the same tuple format as before."""

    with closing(get_connection()) as connection:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT scan_date, asset_name, cve_id, status
            FROM scan_findings
            ORDER BY scan_date DESC, asset_name, cve_id
        """)

        return cursor.fetchall()


def get_scan_runs_history():
    """Return all scan executions, including scans with zero findings."""

    with closing(get_connection()) as connection:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                scan_date,
                imported_at,
                finding_count,
                source_filename
            FROM scan_runs
            ORDER BY scan_date DESC
        """)

        return cursor.fetchall()


# --------------------------------------------------
# Read KEV snapshot history
# --------------------------------------------------

def get_kev_history():
    """Return stored KEV snapshots."""

    with closing(get_connection()) as connection:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT snapshot_date, cve_id
            FROM kev_snapshots
            ORDER BY snapshot_date DESC
        """)

        return cursor.fetchall()


# --------------------------------------------------
# Read review history
# --------------------------------------------------

def get_review_history():
    """Return previously saved review results."""

    with closing(get_connection()) as connection:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT review_date, asset_name, cve_id, change_type
            FROM review_results
            ORDER BY review_date DESC
        """)

        return cursor.fetchall()


# --------------------------------------------------
# Save CISA KEV snapshot
# --------------------------------------------------

def save_kev_snapshot(snapshot_date, kev_cves):
    """Replace the KEV snapshot for a date with the supplied CVE set."""

    with closing(get_connection()) as connection:
        with connection:
            cursor = connection.cursor()

            cursor.execute("""
                DELETE FROM kev_snapshots
                WHERE snapshot_date = ?
            """, (snapshot_date,))

            for cve_id in sorted(set(kev_cves)):
                cursor.execute("""
                    INSERT INTO kev_snapshots (snapshot_date, cve_id)
                    VALUES (?, ?)
                """, (snapshot_date, cve_id))


# --------------------------------------------------
# Backward-compatible scan import function
# --------------------------------------------------

def save_scan_findings(findings):
    """
    Compatibility helper for older code and tests.

    New application code should use save_scan_run() so that empty
    scans can also be recorded.
    """

    findings = list(findings)

    if not findings:
        raise ValueError(
            "Use save_scan_run() to record a scan with zero findings."
        )

    dates = {finding["scan_date"] for finding in findings}

    if len(dates) != 1:
        raise ValueError(
            "All findings in one import must have the same scan date."
        )

    scan_date = dates.pop()
    save_scan_run(scan_date, findings)


# --------------------------------------------------
# Save vulnerability review results
# --------------------------------------------------

def save_review_results(results, review_date):
    """Replace review results from a previous run on the same date."""

    with closing(get_connection()) as connection:
        with connection:
            cursor = connection.cursor()

            cursor.execute("""
                DELETE FROM review_results
                WHERE review_date = ?
            """, (review_date,))

            for result in results:
                cursor.execute("""
                    INSERT INTO review_results (
                        review_date,
                        asset_name,
                        cve_id,
                        change_type
                    )
                    VALUES (?, ?, ?, ?)
                """, (
                    review_date,
                    result["asset_name"],
                    result["cve_id"],
                    result["change"]
                ))
