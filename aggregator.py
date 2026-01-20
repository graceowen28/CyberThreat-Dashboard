import os
import json
import random

class AggregatorService:
    def __init__(self):
        current_script_dir = os.path.dirname(os.path.abspath(__file__))
        project_root = os.path.dirname(current_script_dir)
        self.feed_path = os.path.join(project_root, 'assets', 'live_feed.json')

    def fetch_data(self):
        print(f"   🔍 Aggregator reading from: {self.feed_path}")

        if not os.path.exists(self.feed_path):
            print("   ❌ Error: 'live_feed.json' is missing. Run 'python3 ingest_data.py' first.")
            return []

        try:
            with open(self.feed_path, 'r') as f:
                data = json.load(f)
                print(f"   ✅ Loaded {len(data)} items from Government/Open Feeds.")
                return data
        except Exception as e:
            print(f"   ❌ JSON Error: {e}")
            return []