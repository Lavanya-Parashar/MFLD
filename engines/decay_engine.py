from datetime import datetime

from utils.helpers import load_tracker, save_tracker


class DecayEngine:

    def __init__(self, rules):

        self.rules = rules

    def apply_decay(self):

        decay_rule = self.rules["risk_decay"]

        if not decay_rule["enabled"]:
            return

        tracker = load_tracker()

        current_time = datetime.now()

        for ip, data in tracker.items():

            last_seen = datetime.fromisoformat(
                data["last_seen"]
            )

            hours_passed = (
                current_time - last_seen
            ).total_seconds() / 3600

            decay_value = (
                int(hours_passed)
                * decay_rule["decay_per_hour"]
            )

            data["risk_score"] = max(
                0,
                data["risk_score"] - decay_value
            )

        save_tracker(tracker)