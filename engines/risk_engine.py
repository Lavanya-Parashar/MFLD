from utils.helpers import load_tracker, save_tracker


class RiskEngine:

    def update_risk(self, ip, score, timestamp):

        tracker = load_tracker()

        if ip not in tracker:

            tracker[ip] = {
                "failed_logins": [],
                "risk_score": 0,
                "attempt_count": 0,
                "last_seen": timestamp,
                "last_attempt_time": None,
                "alerts": {
                    "slow_bruteforce": False,
                    "multiple_failed_login": False,
                    "high_risk_alert": False,
                    "very_slow_bruteforce": False
                }
            }

        tracker[ip]["risk_score"] += score
        tracker[ip]["attempt_count"] += 1
        tracker[ip]["last_seen"] = timestamp

        save_tracker(tracker)

        return tracker[ip]["risk_score"]

    def get_risk_score(self, ip):

        tracker = load_tracker()

        if ip in tracker:
            return tracker[ip]["risk_score"]

        return 0
    
    def is_high_risk(self, ip, threshold):

        tracker = load_tracker()

        if ip not in tracker:
            return False

        return tracker[ip]["risk_score"] >= threshold
    
    def calculate_velocity_score(
        self,
        current_time,
        previous_time,
        rules
    ):

        gap_minutes = (
            current_time - previous_time
        ).total_seconds() / 60

        velocity = rules["velocity_scoring"]

        if gap_minutes <= 2:
            return velocity["under_2_min"]

        elif gap_minutes <= 10:
            return velocity["under_10_min"]

        elif gap_minutes <= 60:
            return velocity["under_60_min"]

        return velocity["over_60_min"]