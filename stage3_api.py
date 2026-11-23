
import requests

url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

response = requests.get(url, timeout=30)

print("Status code:", response.status_code)

data = response.json()

print("Catalog title:", data["title"])
print("Number of vulnerabilities:", len(data["vulnerabilities"]))
