import time


class AnomalyConverter:

    #def normalize_score(self, risk_score):

        #if risk_score <= 100:
            #return risk_score

        #return min(
            #round(risk_score / 3),
            #100
        #)
    
    def normalize_score(self, risk_score):

        if risk_score >= 100:
            return 100

        return risk_score
    
    def calculate_severity(self, score):

        score = self.normalize_score(score)

        if score <= 20:
            return "Informational"

        elif score <= 40:
            return "Low"

        elif score <= 60:
            return "Medium"

        elif score <= 80:
            return "High"

        else:
            return "Critical"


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
                self.calculate_severity(
                    alert["risk_score"]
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
                "Failed authentication activity remains within normal operational thresholds.",

            "observed_behaviour":
                f"{alert['count']} failed authentication attempts exceeded the configured threshold for this detection rule.",

            "context_info": {

                "source_ip":
                    alert["source_ip"],

                "attempt_count":
                    alert["count"],

                "alert_type":
                    alert["alert_type"],

                "severity":
                    self.calculate_severity(
                        alert["risk_score"]
                    ),

                "risk_score":
                    alert["risk_score"]
            },

            "timestamp_detected":
                int(time.time() * 1000)

        }

        return anomaly