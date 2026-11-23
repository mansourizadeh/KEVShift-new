
import streamlit as st
import pandas as pd
from datetime import date

import database
from csv_importer import import_scan_csv
from kev_client import fetch_kev_catalog
from change_detector import detect_changes
from reporting import export_report


st.set_page_config(
    page_title="KEVShift",
    layout="wide"
)

st.title(" KEVShift")
st.caption("Known Exploited Vulnerabilities Review Dashboard")
st.warning(
    "KEV inclusion indicates known exploitation in the wild, "
    "not confirmed exploitation of your assets. "
    "Missing findings do not confirm remediation."
)

database.init_db()

# Sidebar
st.sidebar.header("Controls")

uploaded_file = st.sidebar.file_uploader(
    "Upload Vulnerability Scan CSV",
    type=["csv"]
)

# Load current CISA KEV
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

        except Exception as error:
            st.error(f"KEV download failed: {error}")

# Import scan
if uploaded_file is not None:
    if st.button("Import Scan"):
        try:
            uploaded_file.seek(0)

            findings = import_scan_csv(uploaded_file)

            database.save_scan_findings(findings)

            st.success(
                f"Successfully imported {len(findings)} findings."
            )

        except Exception as error:
            st.error(f"Import failed: {error}")

# Read database
connection = database.get_connection()

scan_dates = pd.read_sql_query(
    """
    SELECT DISTINCT scan_date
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

connection.close()

# Metrics
col1, col2, col3 = st.columns(3)

col1.metric("Scan Dates", len(scan_dates))
col2.metric("KEV Snapshots", len(kev_dates))
col3.metric("Latest Scan", scan_dates.iloc[0, 0] if not scan_dates.empty else "N/A")

st.divider()

# Comparison
st.header("Vulnerability Review")

if st.button("Run Comparison"):

    if len(scan_dates) < 2:
        st.warning("At least two scan dates are required.")

    elif len(kev_dates) < 2:
        st.warning("At least two KEV snapshots are required.")

    else:
        connection = database.get_connection()
        cursor = connection.cursor()

        latest_scan_date = scan_dates.iloc[0, 0]
        previous_scan_date = scan_dates.iloc[1, 0]

        latest_kev_date = kev_dates.iloc[0, 0]
        previous_kev_date = kev_dates.iloc[1, 0]

        cursor.execute("""
            SELECT asset_name, cve_id, status
            FROM scan_runs
            WHERE scan_date = ?
        """, (previous_scan_date,))

        previous_scan = set(cursor.fetchall())


        cursor.execute("""
            SELECT asset_name, cve_id, status
            FROM scan_runs
            WHERE scan_date = ?
        """, (latest_scan_date,))

        latest_scan = set(cursor.fetchall())

        previous_kev = {row[0] for row in cursor.fetchall()}

        cursor.execute("""
            SELECT cve_id
            FROM kev_snapshots
            WHERE snapshot_date = ?
        """, (latest_kev_date,))

        latest_kev = {row[0] for row in cursor.fetchall()}

        connection.close()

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

        st.write("Previous scan:", previous_scan_date)
        st.write("Latest scan:", latest_scan_date)

        st.write("Previous KEV:", previous_kev_date)
        st.write("Latest KEV:", latest_kev_date)

        if results:

            df = pd.DataFrame(results)

            st.dataframe(
                df,
                use_container_width=True,
                hide_index=True
            )

            st.metric("Detected Changes", len(results))

            export_report(
                results,
                "data/kevshift_report.csv"
            )

            csv_data = df.to_csv(
                index=False
            ).encode("utf-8-sig")

            st.download_button(
                label="Download Review Report",
                data=csv_data,
                file_name="kevshift_report.csv",
                mime="text/csv"
            )

        else:
            st.info("No changes detected.")

st.divider()

# Database history
st.header("Scan History")

history = database.get_scan_history()

if history:
    history_df = pd.DataFrame(
        history,
        columns=[
            "Scan Date",
            "Asset",
            "CVE",
            "Status"
        ]
    )

    st.dataframe(
        history_df,
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No scan history available.")

st.divider()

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
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No review history available.")