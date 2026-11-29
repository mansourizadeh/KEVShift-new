
from datetime import date

import database
from kev_client import fetch_kev_catalog

kev_cves = fetch_kev_catalog()

today = date.today().isoformat()

database.save_kev_snapshot(today, kev_cves)

print("KEV snapshot saved successfully!")
print("Snapshot date:", today)
print("Total CVEs saved:", len(kev_cves))

history = database.get_kev_history()

print("Total database records:", len(history))
