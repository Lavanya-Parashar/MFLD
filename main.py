from utils.helpers import load_csv, save_alert
from parsers.windows_parser import parse_windows_log
from engines.rule_engine import RuleEngine
from engines.risk_engine import RiskEngine
from engines.correlation_engine import CorrelationEngine
from utils.helpers import load_tracker, save_tracker
from engines.decay_engine import DecayEngine
from datetime import datetime
from ingestion.anomaly_converter import AnomalyConverter
from ingestion.opensearch_writer import OpenSearchWriter

import json

# Load Rules
with open("configs/rules.json") as f:
    rules = json.load(f)

rule_engine = RuleEngine(rules)
risk_engine = RiskEngine()
correlation_engine = CorrelationEngine()
decay_engine = DecayEngine(rules)
converter = AnomalyConverter()
opensearch_writer = OpenSearchWriter()

logs = load_csv("data/windowtest_logs.csv")

decay_engine.apply_decay()

for log in logs:

    event = parse_windows_log(log)
    if event["event_type"] == "failed_login":

        tracker = load_tracker()

        ip = event["source_ip"]

        if (
            ip in tracker
            and tracker[ip].get("last_attempt_time")
        ):

            previous_time = datetime.fromisoformat(
                tracker[ip]["last_attempt_time"]
            )

            current_time = datetime.fromisoformat(
                event["timestamp"]
            )

            score = risk_engine.calculate_velocity_score(
                current_time,
                previous_time,
                rules
            )

        else:

            score = rules["base_failed_login_score"]

        risk_engine.update_risk(
            ip,
            score,
            event["timestamp"]
        )

        tracker = load_tracker()

        if ip in tracker:

            tracker[ip]["last_attempt_time"] = (
                event["timestamp"]
            )

            save_tracker(tracker)

    correlation_engine.track_event(event)

    alert = rule_engine.detect_multiple_failed_logins(event)

    tracker = load_tracker()

    slow_alert = rule_engine.detect_slow_bruteforce(
        event,
        tracker
    )

    very_slow_alert = (
        rule_engine.detect_very_slow_bruteforce(
            event,
            tracker
        )
    )

    if alert:

        score = risk_engine.update_risk(
            alert["source_ip"],
            rules["multiple_failed_login"]["risk_score"],
            event["timestamp"]
        )

        alert["risk_score"] = score

        save_alert(alert)
        anomaly = converter.convert(alert)
        opensearch_writer.send(anomaly)

        print(f"""
            ALERT GENERATED
            -------------------
            Type       : {alert['alert_type']}
            Source IP  : {alert['source_ip']}
            Attempts   : {alert['count']}
            Severity   : {alert['severity']}
            Risk Score : {alert['risk_score']} """)
    
    if slow_alert: 

        score = risk_engine.update_risk(
            slow_alert["source_ip"],
            rules["slow_bruteforce"]["risk_score"],
            event["timestamp"]
        )

        slow_alert["risk_score"] = score

        save_alert(slow_alert)
        anomaly = converter.convert(slow_alert)
        opensearch_writer.send(anomaly)

        print(f"""
            SLOW BRUTEFORCE ALERT
            -------------------
            Source IP  : {slow_alert['source_ip']}
            Attempts   : {slow_alert['count']}
            Severity   : {slow_alert['severity']}
            Risk Score : {slow_alert['risk_score']}
        """)
    
    if very_slow_alert:

        score = risk_engine.update_risk(
            very_slow_alert["source_ip"],
            rules["very_slow_bruteforce"]["risk_score"],
            event["timestamp"]
        )

        very_slow_alert["risk_score"] = score

        save_alert(very_slow_alert)
        anomaly = converter.convert(very_slow_alert)
        opensearch_writer.send(anomaly)

        print(f"""
            VERY SLOW BRUTEFORCE ALERT
            -------------------
            Source IP  : {very_slow_alert['source_ip']}
            Attempts   : {very_slow_alert['count']}
            Severity   : {very_slow_alert['severity']}
            Risk Score : {very_slow_alert['risk_score']}
        """)                


    current_score = risk_engine.get_risk_score(
        event["source_ip"]
    )

    tracker = load_tracker()

    if (
        current_score >= rules["final_alert_threshold"]
        and
        not tracker[event["source_ip"]]["alerts"]["high_risk_alert"]
    ):

        tracker[event["source_ip"]]["alerts"]["high_risk_alert"] = True

        from utils.helpers import save_tracker
        save_tracker(tracker)

        print(f"""
            HIGH RISK ENTITY DETECTED
            -------------------
            Source IP  : {event['source_ip']}
            Risk Score : {current_score}
            Status     : Escalated Threat
        """)

    