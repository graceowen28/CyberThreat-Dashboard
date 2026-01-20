import requests
import json
import os
import urllib3
import random
from datetime import datetime

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# 1 demo
OUTPUT_FILE = os.path.join("assets", "live_feed.json")
CISA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"

HEADERS = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'}

def determine_type(desc, name):
    """ Parses text to find specific threat types """
    text = (desc + " " + name).lower()
    if "ransom" in text: return "Ransomware"
    if "sql" in text and "injection" in text: return "SQL Injection"
    if "code execution" in text or "rce" in text: return "Remote Code Exec"
    if "privilege" in text: return "Privilege Escalation"
    if "denial of service" in text or "dos" in text: return "DoS Attack"
    if "buffer overflow" in text: return "Buffer Overflow"
    if "deserialization" in text: return "Deserialization"
    if "phishing" in text: return "Phishing"
    return "Vulnerability"

def fetch_gov_data():
    print(f"--- STARTING SMART LOCATION INGESTION ({datetime.now().strftime('%H:%M:%S')}) ---")
    collected = []


# demo 2
    # 1. CISA KEV (Vulnerabilities) -> GLOBAL
    try:
        r = requests.get(CISA_URL, headers=HEADERS, timeout=15, verify=False)
        if r.status_code == 200:
            vulnerabilities = r.json().get('vulnerabilities', [])
            print(f"   CISA: Found {len(vulnerabilities)} exploits.")

            for v in vulnerabilities[:40]:
                specific_type = determine_type(v.get('shortDescription', ''), v.get('vulnerabilityName', ''))

                # CISA doesn't list victim countries (Software is global)
                # But we check description just in case
                loc = "Global"
                desc = v.get('shortDescription', '')
                if "United Kingdom" in desc or " UK " in desc: loc = "UK"

                collected.append({
                    "indicator": v.get('cveID'),
                    "source": "CISA KEV",
                    "type": specific_type,
                    "desc": f"{v.get('product')}: {v.get('shortDescription')}",
                    "raw_target": loc, # Passes real location to App
                    "link": f"https://nvd.nist.gov/vuln/detail/{v.get('cveID')}"
                })
    except Exception as e:
        print(f"   CISA Error: {e}")

    # 2. FEODO TRACKER (Botnets) -> SPECIFIC COUNTRIES
    try:
        r = requests.get(FEODO_URL, headers=HEADERS, timeout=10, verify=False)
        if r.status_code == 200:
            data = r.json()
            print(f"   ✅ FEODO: Found {len(data)} botnets.")

            for i in data[:15]:
                # EXTRACT REAL COUNTRY FROM FEED
                # Feodo provides a 'country' field (e.g., 'US', 'RU', 'CN')
                real_country = i.get('country', 'Global')

                # Map codes to full names for the Dashboard
                country_map = {"US": "USA", "GB": "UK", "RU": "Russia", "CN": "China", "DE": "Germany", "FR": "France", "BR": "Brazil"}
                readable_country = country_map.get(real_country, real_country)

                collected.append({
                    "indicator": i.get('ip_address'),
                    "source": "Feodo Tracker",
                    "type": "Botnet C2",
                    "desc": f"Active Botnet Command Node ({i.get('malware')}) detected in {readable_country}.",
                    "raw_target": readable_country, # Passes REAL Country to App
                    "link": "https://feodotracker.abuse.ch"
                })
    except Exception as e:
        print(f"   Feodo Error: {e}")

    # Save
    os.makedirs("assets", exist_ok=True)
    with open(OUTPUT_FILE, "w") as f:
        json.dump(collected, f, indent=4)
    print(f"\n PIPELINE COMPLETE: Saved {len(collected)} items with Location Data.")

if __name__ == "__main__":
    fetch_gov_data()