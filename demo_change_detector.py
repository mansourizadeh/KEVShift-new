
from change_detector import detect_changes

# Previous scan
previous_scan = {
    ("Web-Server-01", "CVE-2025-12345"),
    ("Database-01", "CVE-2024-45678"),
    ("Mail-Server-01", "CVE-2023-11111")
}

# Latest scan
latest_scan = {
    ("Web-Server-01", "CVE-2025-12345"),
    ("Database-01", "CVE-2024-45678")
}

# Previous KEV catalog
previous_kev = {
    "CVE-2024-45678"
}

# Latest KEV catalog
latest_kev = {
    "CVE-2024-45678",
    "CVE-2025-12345",
    "CVE-2023-11111"
}

results = detect_changes(
    previous_scan,
    latest_scan,
    previous_kev,
    latest_kev
)

print("KEVShift Change Detection")
print("----------------------")

for result in results:
    print(result)
