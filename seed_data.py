import json
import os
from utils.aggregator import AggregatorService

def seed_resilience_cache():
    print("--- SEEDING RESILIENCE CACHE ---")

    # 1. Initialise service
    service = AggregatorService()

    # 2. Force-fetch data from the APIs (Bypassing the 'failover' check)
    print("1. Contacting AlienVault...")
    av_data = service.fetch_alienvault()
    print(f"   > Got {len(av_data)} items.")

    print("2. Contacting URLHaus...")
    uh_data = service.fetch_urlhaus()
    print(f"   > Got {len(uh_data)} items.")

    # 3. Combine Data
    all_data = av_data + uh_data

    # 4. Save to the cache file (Creating the "Black Box")
    if len(all_data) > 0:
        # Ensure directory exists
        os.makedirs("assets", exist_ok=True)

# demo 3
        # Write the file
        file_path = "assets/cache_backup.json"
        with open(file_path, "w") as f:
            json.dump(all_data, f, indent=4)

        print(f"\nSUCCESS: Saved {len(all_data)} threats to '{file_path}'.")
        print("Now run 'python3 app.py' and your Failover Engine will work.")
    else:
        print("\nCRITICAL FAILURE: Your internet connection is blocking ALL APIs.")
        print("You are on a restricted network (University/Office).")
        print("The code cannot fetch data to build the cache.")

if __name__ == "__main__":
    seed_resilience_cache()