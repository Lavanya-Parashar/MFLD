import time


class AnomalyConverter:

    def normalize_score(self, risk_score):

        if risk_score >= 100:
            return 100

        return risk_score

    def normalize_severity(self, severity):

        mapping = {
            "low": "Low",
            "medium": "Medium",
            "high": "High",
            "critical": "Critical"
        }

        return mapping.get(
            severity.lower(),
            "Medium"
        )

    def convert(self, alert):

        anomaly_name_map = {

            "multiple_failed_login":
                "Multiple Failed Login Attempts",

            "slow_bruteforce":
                "Slow Brute Force Attack",

            "very_slow_bruteforce":
                "Very Slow Brute Force Attack"
        }

        descriptions = {

            "multiple_failed_login":
                "Multiple failed logins detected within configured time window.",

            "slow_bruteforce":
                "Repeated login failures detected across long duration.",

            "very_slow_bruteforce":
                "Low frequency brute force activity detected over 24 hours."
        }

        anomaly = {

            "anomaly_name":
                anomaly_name_map.get(
                    alert["alert_type"],
                    alert["alert_type"]
                ),

            "anomaly_category":
                "Access & Authentication",

            "anomaly_type":
                "Rule",

            "anomaly_description":
                descriptions.get(
                    alert["alert_type"],
                    "Authentication anomaly detected."
                ),

            "anomaly_severity":
                self.normalize_severity(
                    alert["severity"]
                ),

            "anomaly_score":
                self.normalize_score(
                    alert["risk_score"]
                ),

            "entity_type":
                "IP",

            "entity_id":
                alert["source_ip"],

            "entity_name":
                alert["source_ip"],

            "expected_behaviour":
                "Low number of failed logins.",

            "observed_behaviour":
                f"{alert['count']} failed login attempts observed.",

            "context_info": {

                "source_ip":
                    alert["source_ip"],

                "attempt_count":
                    alert["count"],

                "alert_type":
                    alert["alert_type"],

                "severity":
                    alert["severity"],

                "risk_score":
                    alert["risk_score"]
            },

            "timestamp_detected":
                int(time.time() * 1000)
        }

        return anomaly