
import requests


KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


def fetch_kev_catalog():
    response = requests.get(KEV_URL, timeout=30)

    response.raise_for_status()

    data = response.json()

    if "vulnerabilities" not in data:
        raise ValueError("Invalid CISA KEV data.")

    vulnerabilities = data["vulnerabilities"]

    kev_cves = set()

    for vulnerability in vulnerabilities:
        cve_id = vulnerability.get("cveID")

        if cve_id:
            kev_cves.add(cve_id)

    return kev_cves
