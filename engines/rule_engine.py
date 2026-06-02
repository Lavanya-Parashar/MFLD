from collections import defaultdict
from datetime import datetime, timedelta

# In-memory sliding window tracker
failed_attempts = defaultdict(list)


class RuleEngine:

    def __init__(self, rules):

        self.rules = rules

    # FAST BRUTE FORCE DETECTION
    def detect_multiple_failed_logins(self, event):

        from utils.helpers import load_tracker, save_tracker

        rule = self.rules["multiple_failed_login"]

        # Only process failed login events
        if event["event_type"] != "failed_login":
            return None

        ip = event["source_ip"]

        tracker = load_tracker()

        # Skip duplicate alert generation
        if (
            ip in tracker and
            tracker[ip]["alerts"]["multiple_failed_login"]
        ):
            return None

        # Convert timestamp
        timestamp = datetime.fromisoformat(
            event["timestamp"]
        )

        # Store timestamp in memory
        failed_attempts[ip].append(timestamp)

        # Sliding time window
        window = timedelta(
            minutes=rule["time_window_minutes"]
        )

        # Keep only recent timestamps
        failed_attempts[ip] = [
            t for t in failed_attempts[ip]
            if timestamp - t <= window
        ]

        # Threshold crossed
        if len(failed_attempts[ip]) >= rule["threshold"]:

            # Mark alert generated
            tracker[ip]["alerts"]["multiple_failed_login"] = True

            save_tracker(tracker)

            return {
                "alert_type": "multiple_failed_login",
                "source_ip": ip,
                "count": len(failed_attempts[ip]),
                "severity": rule["severity"]
            }

        return None

    # SLOW BRUTE FORCE DETECTION
    def detect_slow_bruteforce(self, event, tracker):

        from utils.helpers import save_tracker

        rule = self.rules["slow_bruteforce"]

        # Rule disabled
        if not rule["enabled"]:
            return None

        ip = event["source_ip"]

        # IP not tracked
        if ip not in tracker:
            return None

        # Skip duplicate alert
        if tracker[ip]["alerts"]["slow_bruteforce"]:
            return None

        timestamps = tracker[ip]["failed_logins"]

        current_time = datetime.fromisoformat(
            event["timestamp"]
        )

        # Long-term tracking window
        tracking_window = timedelta(
            hours=rule["tracking_hours"]
        )

        valid_attempts = []

        # Check timestamps within tracking window
        for ts in timestamps:

            ts_obj = datetime.fromisoformat(ts)

            if current_time - ts_obj <= tracking_window:
                valid_attempts.append(ts)

        # Threshold crossed
        if len(valid_attempts) >= rule["threshold"]:

            # Mark alert generated
            tracker[ip]["alerts"]["slow_bruteforce"] = True

            save_tracker(tracker)

            return {
                "alert_type": "slow_bruteforce",
                "source_ip": ip,
                "count": len(valid_attempts),
                "severity": rule["severity"]
            }

        return None
    
    def detect_very_slow_bruteforce(self, event, tracker):

        rule = self.rules["very_slow_bruteforce"]

        if not rule["enabled"]:
            return None

        ip = event["source_ip"]

        if ip not in tracker:
            return None
        
        if tracker[ip]["alerts"].get("very_slow_bruteforce", False):
            return None

        timestamps = tracker[ip]["failed_logins"]

        current_time = datetime.fromisoformat(
            event["timestamp"]
        )

        tracking_window = timedelta(
            hours=rule["tracking_hours"]
        )

        valid_attempts = []

        for ts in timestamps:

            ts_obj = datetime.fromisoformat(ts)

            if current_time - ts_obj <= tracking_window:
                valid_attempts.append(ts)

        if len(valid_attempts) >= rule["threshold"]:

            from utils.helpers import save_tracker

            tracker[ip]["alerts"]["very_slow_bruteforce"]=True

            save_tracker(tracker)

            return{
                "alert_type": "very_slow_bruteforce",
                "source_ip": ip,
                "count": len(valid_attempts),
                "severity": rule["severity"]
            }

        return None