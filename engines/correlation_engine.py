from utils.helpers import load_tracker, save_tracker


class CorrelationEngine:

    def track_event(self, event):

        tracker = load_tracker()

        ip = event["source_ip"]

        if ip not in tracker:

            tracker[ip] = {
                "failed_logins": [],
                "risk_score": 0,
                "attempt_count": 0,
                "last_seen": event["timestamp"],
                "last_attempt_time": None, 
                "alerts":{
                    "slow_bruteforce": False,
                    "multiple_failed_login": False,
                    "high_risk_alert": False,
                    "very_slow_bruteforce": False
                }
            }

        # Track failed login timestamps
        if event["event_type"] == "failed_login":

            tracker[ip]["failed_logins"].append(
                event["timestamp"]
            )

            tracker[ip]["last_seen"] = event["timestamp"]

        save_tracker(tracker)

        return tracker[ip]