
cursor.execute("""
CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_date TEXT,
    asset_name TEXT,
    cve_id TEXT,
    status TEXT,
    UNIQUE(scan_date, asset_name, cve_id)
)
""")
