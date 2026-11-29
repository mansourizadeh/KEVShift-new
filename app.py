import streamlit as st
import pandas as pd
from datetime import date
from pathlib import Path

import database
from csv_importer import import_scan_csv
from kev_client import fetch_kev_catalog
from change_detector import detect_changes
from reporting import export_report


# --------------------------------------------------
# Page configuration
# --------------------------------------------------

st.set_page_config(
    page_title="KEVShift",
    layout="wide"
)

st.title("KEVShift")
st.caption("Known Exploited Vulnerabilities Review Dashboard")


# --------------------------------------------------
# Project paths
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent

REPORT_PATH = (
    PROJECT_ROOT
    / "data"
    / "kevshift_report.csv"
)


# --------------------------------------------------
# Important information
# --------------------------------------------------

st.warning(
    "KEV inclusion indicates known exploitation in the wild, "
    "not confirmed exploitation of your assets. "
    "Missing findings do not confirm remediation."
)


# --------------------------------------------------
# Initialize database
# --------------------------------------------------

database.init_db()


# --------------------------------------------------
# Sidebar controls
# --------------------------------------------------

st.sidebar.header("Controls")

uploaded_file = st.sidebar.file_uploader(
    "Upload Vulnerability Scan CSV",
    type=["csv"]
)

# The date is entered separately so header-only CSV files can
# still represent a scan that completed with zero findings.
selected_scan_date = st.sidebar.date_input(
    "Scan date",
    value=date.today()
).isoformat()


# --------------------------------------------------
# Update CISA KEV catalog
# --------------------------------------------------

if st.sidebar.button("Update CISA KEV"):

    with st.spinner("Downloading CISA KEV catalog..."):

        try:
            kev_cves = fetch_kev_catalog()

            database.save_kev_snapshot(
                date.today().isoformat(),
                kev_cves
            )

            st.success(
                f"CISA KEV updated: {len(kev_cves)} CVEs"
            )

        except (ConnectionError, ValueError) as error:
            st.error(f"KEV update failed: {error}")

        except Exception as error:
            st.error(f"Unexpected KEV update error: {error}")


# --------------------------------------------------
# Import vulnerability scan
# --------------------------------------------------

if uploaded_file is not None:

    if st.button("Import Scan"):

        try:
            uploaded_file.seek(0)
            findings = import_scan_csv(uploaded_file)

            # Non-empty CSV files must contain the selected scan date.
            csv_scan_dates = {
                finding["scan_date"]
                for finding in findings
            }

            if csv_scan_dates and csv_scan_dates != {selected_scan_date}:
                st.error(
                    "The scan date selected in the sidebar does not "
                    "match the scan_date values in the CSV."
                )
                st.stop()

            # Reject duplicate scan dates rather than silently ignoring rows.
            if database.scan_date_exists(selected_scan_date):
                st.error(
                    f"A scan for {selected_scan_date} already exists. "
                    "Duplicate scan imports are not allowed."
                )
                st.stop()

            # Save the scan execution and its findings together.
            # This also records a scan when findings is an empty list.
            database.save_scan_run(
                selected_scan_date,
                findings,
                uploaded_file.name
            )

            st.success(
                f"Scan recorded for {selected_scan_date}. "
                f"Imported {len(findings)} findings."
            )

        except (ValueError, KeyError) as error:
            st.error(f"Import failed: {error}")

        except Exception as error:
            st.error(f"Unexpected import error: {error}")


# --------------------------------------------------
# Read scan and KEV dates
# --------------------------------------------------

connection = database.get_connection()

try:
    scan_dates = pd.read_sql_query(
        """
        SELECT scan_date
        FROM scan_runs
        ORDER BY scan_date DESC
        """,
        connection
    )

    kev_dates = pd.read_sql_query(
        """
        SELECT DISTINCT snapshot_date
        FROM kev_snapshots
        ORDER BY snapshot_date DESC
        """,
        connection
    )

finally:
    connection.close()


# --------------------------------------------------
# Dashboard metrics
# --------------------------------------------------

col1, col2, col3 = st.columns(3)

col1.metric(
    "Scan Runs",
    len(scan_dates)
)

col2.metric(
    "KEV Snapshots",
    len(kev_dates)
)

latest_scan_date_display = (
    scan_dates.iloc[0]["scan_date"]
    if not scan_dates.empty
    else "N/A"
)

col3.metric(
    "Latest Scan",
    latest_scan_date_display
)

st.divider()


# --------------------------------------------------
# Vulnerability comparison
# --------------------------------------------------

if st.button("Run Comparison"):

    # Scan runs include scans with zero findings.
    if len(scan_dates) < 2:
        st.warning("At least two scan dates are required.")
        st.stop()

    # The query is ordered newest first.
    latest_scan_date = str(scan_dates.iloc[0]["scan_date"])
    previous_scan_date = str(scan_dates.iloc[1]["scan_date"])

    # Find the latest KEV snapshot on or before each scan date.
    available_kev_dates = [
        str(snapshot_date)
        for snapshot_date in kev_dates["snapshot_date"].tolist()
    ]

    previous_kev_candidates = [
        snapshot_date
        for snapshot_date in available_kev_dates
        if snapshot_date <= previous_scan_date
    ]

    latest_kev_candidates = [
        snapshot_date
        for snapshot_date in available_kev_dates
        if snapshot_date <= latest_scan_date
    ]

    if not previous_kev_candidates:
        st.warning(
            "No KEV snapshot exists on or before the previous scan date "
            f"({previous_scan_date}). A reliable comparison cannot be performed."
        )
        st.stop()

    if not latest_kev_candidates:
        st.warning(
            "No KEV snapshot exists on or before the latest scan date "
            f"({latest_scan_date}). A reliable comparison cannot be performed."
        )
        st.stop()

    previous_kev_date = previous_kev_candidates[0]
    latest_kev_date = latest_kev_candidates[0]

    # Read findings and the selected KEV snapshots.
    connection = database.get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT asset_name, cve_id, status
            FROM scan_findings
            WHERE scan_date = ?
            """,
            (previous_scan_date,)
        )
        previous_scan = set(cursor.fetchall())

        cursor.execute(
            """
            SELECT asset_name, cve_id, status
            FROM scan_findings
            WHERE scan_date = ?
            """,
            (latest_scan_date,)
        )
        latest_scan = set(cursor.fetchall())

        cursor.execute(
            """
            SELECT cve_id
            FROM kev_snapshots
            WHERE snapshot_date = ?
            """,
            (previous_kev_date,)
        )
        previous_kev = {
            row[0] for row in cursor.fetchall()
        }

        cursor.execute(
            """
            SELECT cve_id
            FROM kev_snapshots
            WHERE snapshot_date = ?
            """,
            (latest_kev_date,)
        )
        latest_kev = {
            row[0] for row in cursor.fetchall()
        }

    except Exception as error:
        st.error(f"Could not read comparison data: {error}")
        st.stop()

    finally:
        connection.close()

    # Comparison metadata is used both on screen and in the CSV report.
    comparison_metadata = {
        "previous_scan_date": previous_scan_date,
        "latest_scan_date": latest_scan_date,
        "previous_kev_snapshot_date": previous_kev_date,
        "latest_kev_snapshot_date": latest_kev_date
    }

    # Detect changes and save the review history.
    try:
        results = detect_changes(
            previous_scan,
            latest_scan,
            previous_kev,
            latest_kev
        )

        database.save_review_results(
            results,
            date.today().isoformat()
        )

    except Exception as error:
        st.error(f"Comparison failed: {error}")
        st.stop()

    # Display comparison dates.
    st.subheader("Comparison Period")

    st.write("Previous scan:", previous_scan_date)
    st.write("Latest scan:", latest_scan_date)
    st.write("Previous KEV snapshot:", previous_kev_date)
    st.write("Latest KEV snapshot:", latest_kev_date)

    if previous_kev_date == latest_kev_date:
        st.info(
            "Both scans use the same KEV snapshot. "
            "KEV catalog changes between the scan dates cannot be "
            "identified from the available snapshots."
        )

    # Display comparison results.
    st.subheader("Detected Changes")

    if results:
        results_df = pd.DataFrame(results)

        st.dataframe(
            results_df,
            width="stretch",
            hide_index=True
        )

        st.metric("Detected Changes", len(results))

    else:
        st.info("No changes detected.")

    # Always create a fresh report, including when there are no changes.
    try:
        export_report(
            results,
            REPORT_PATH,
            comparison_metadata
        )

        report_data = REPORT_PATH.read_bytes()

        st.download_button(
            label="Download Review Report",
            data=report_data,
            file_name="kevshift_report.csv",
            mime="text/csv"
        )

        st.success("Review report generated successfully.")

    except Exception as error:
        st.error(f"Report export failed: {error}")


st.divider()


# --------------------------------------------------
# Scan execution history
# --------------------------------------------------

st.header("Scan Execution History")

scan_runs_history = database.get_scan_runs_history()

if scan_runs_history:
    scan_runs_df = pd.DataFrame(
        scan_runs_history,
        columns=[
            "Scan Date",
            "Import Time",
            "Finding Count",
            "Source File"
        ]
    )

    st.dataframe(
        scan_runs_df,
        width="stretch",
        hide_index=True
    )

else:
    st.info("No scan executions have been recorded.")


# --------------------------------------------------
# Individual finding history
# --------------------------------------------------

st.header("Scan Finding History")

scan_history = database.get_scan_history()

if scan_history:
    history_df = pd.DataFrame(
        scan_history,
        columns=[
            "Scan Date",
            "Asset",
            "CVE",
            "Status"
        ]
    )

    st.dataframe(
        history_df,
        width="stretch",
        hide_index=True
    )

else:
    st.info("No vulnerability findings are recorded.")


st.divider()


# --------------------------------------------------
# KEV snapshot history
# --------------------------------------------------

st.header("CISA KEV Snapshot History")

kev_history = database.get_kev_history()

if kev_history:
    kev_history_df = pd.DataFrame(
        kev_history,
        columns=[
            "Snapshot Date",
            "CVE"
        ]
    )

    st.dataframe(
        kev_history_df,
        width="stretch",
        hide_index=True
    )

else:
    st.info("No KEV snapshot history available.")


st.divider()


# --------------------------------------------------
# Review history
# --------------------------------------------------

st.header("Review History")

review_history = database.get_review_history()

if review_history:
    review_df = pd.DataFrame(
        review_history,
        columns=[
            "Review Date",
            "Asset",
            "CVE",
            "Change Type"
        ]
    )

    st.dataframe(
        review_df,
        width="stretch",
        hide_index=True
    )

else:
    st.info("No review history available.")
