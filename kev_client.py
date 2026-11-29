import re

import requests


KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")


def fetch_kev_catalog():
    """
    Download the official CISA KEV catalog and return its CVE IDs.

    Raises a clear error if the request fails or the response does not
    have the expected structure.
    """

    try:
        response = requests.get(KEV_URL, timeout=30)
        response.raise_for_status()

    except requests.exceptions.Timeout as error:
        raise ConnectionError(
            "The request to CISA timed out. Please try again."
        ) from error

    except requests.exceptions.HTTPError as error:
        status_code = (
            error.response.status_code
            if error.response is not None
            else "unknown"
        )
        raise ConnectionError(
            f"CISA returned an HTTP error: {status_code}."
        ) from error

    except requests.exceptions.RequestException as error:
        raise ConnectionError(
            f"Could not connect to the CISA KEV catalog: {error}"
        ) from error

    try:
        data = response.json()
    except ValueError as error:
        raise ValueError(
            "CISA returned a response that is not valid JSON."
        ) from error

    if not isinstance(data, dict):
        raise ValueError(
            "Invalid CISA KEV data: the response must be a JSON object."
        )

    vulnerabilities = data.get("vulnerabilities")

    if not isinstance(vulnerabilities, list):
        raise ValueError(
            "Invalid CISA KEV data: 'vulnerabilities' must be a list."
        )

    kev_cves = set()

    for item_number, vulnerability in enumerate(vulnerabilities, start=1):

        if not isinstance(vulnerability, dict):
            raise ValueError(
                "Invalid CISA KEV data: "
                f"vulnerability entry {item_number} must be an object."
            )

        cve_id = vulnerability.get("cveID")

        if not isinstance(cve_id, str):
            raise ValueError(
                "Invalid CISA KEV data: "
                f"entry {item_number} has no valid cveID."
            )

        cve_id = cve_id.strip().upper()

        if not CVE_PATTERN.fullmatch(cve_id):
            raise ValueError(
                "Invalid CISA KEV data: "
                f"entry {item_number} contains an invalid CVE ID."
            )

        kev_cves.add(cve_id)

    return kev_cves
