
from kev_client import fetch_kev_catalog

kev_cves = fetch_kev_catalog()

print("CISA KEV downloaded successfully!")
print("Total CVEs:", len(kev_cves))

print("\nFirst 10 CVEs:")

for cve in sorted(kev_cves)[:10]:
    print(cve)
