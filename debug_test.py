import requests

def test_connection():
    print("--- DIAGNOSTIC TEST ---")

    # 1. Test ThreatFox (No Key)
    try:
        print("1. Testing ThreatFox Connection...")
        payload = {"query": "get_iocs", "days": 3}
        r = requests.post("https://threatfox-api.abuse.ch/api/v1/", json=payload, timeout=10)
        print(f"   Status Code: {r.status_code}")
        data = r.json()
        print(f"   Query Status: {data.get('query_status')}")
        print(f"   Items Found: {len(data.get('data', []))}")
        if len(data.get('data', [])) > 0:
            print("   ✅ ThreatFox is working.")
        else:
            print("   ❌ ThreatFox returned 0 items.")
    except Exception as e:
        print(f"   ❌ Connection Failed: {e}")

    print("\n----------------------\n")

if __name__ == "__main__":
    test_connection()