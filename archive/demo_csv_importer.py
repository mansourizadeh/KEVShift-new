with open("data/sample_scan.csv", "r", encoding="utf-8-sig") as file:
    findings = import_scan_csv(file)