from parsers.windows_parser import parse_windows_log

from engines.rule_engine import RuleEngine
from engines.risk_engine import RiskEngine
from engines.correlation_engine import CorrelationEngine
from engines.decay_engine import DecayEngine

from utils.helpers import (
    save_alert,
    load_tracker,
    save_tracker
)

from datetime import datetime

from ingestion.anomaly_converter import (
    AnomalyConverter
)

from ingestion.anomaly_sender import (
    AnomalySender
)

from consumers.consumer import get_consumer

import json


# -----------------------------
# LOAD CONFIG
# -----------------------------

with open("configs/rules.json") as f:
    rules = json.load(f)

rule_engine = RuleEngine(rules)
risk_engine = RiskEngine()
correlation_engine = CorrelationEngine()
decay_engine = DecayEngine(rules)

converter = AnomalyConverter()
sender = AnomalySender()


# -----------------------------
# APPLY RISK DECAY
# -----------------------------

decay_engine.apply_decay()


# -----------------------------
# KAFKA CONSUMER
# -----------------------------

consumer = get_consumer()

print("Waiting for Kafka logs...")

for message in consumer:

    try:

        log = message.value
        print(
            f"[CONNECTED] Event received from {message.topic}"
        )

    except Exception as e:

        print(
            f"[SKIPPED] Invalid event format"
        )

    try:

        event = parse_windows_log(log)
        if event and event["event_type"]:

            print(
                f"DETECTION EVENT: "
                f"{event['event_type']}"
            )

        if not event:
            continue

        if not event["event_type"]:
            continue

        # -----------------------------
        # FAILED LOGIN PROCESSING
        # -----------------------------

        if event["event_type"] == "failed_login":

            tracker = load_tracker()

            ip = event["source_ip"]

            if (
                ip in tracker
                and tracker[ip].get(
                    "last_attempt_time"
                )
            ):

                previous_time = (
                    datetime.fromisoformat(
                        tracker[ip][
                            "last_attempt_time"
                        ]
                    )
                )

                current_time = (
                    datetime.fromisoformat(
                        event["timestamp"]
                    )
                )

                score = (
                    risk_engine.calculate_velocity_score(
                        current_time,
                        previous_time,
                        rules
                    )
                )

            else:

                score = rules[
                    "base_failed_login_score"
                ]

            risk_engine.update_risk(
                ip,
                score,
                event["timestamp"]
            )

            tracker = load_tracker()

            if ip in tracker:

                tracker[ip][
                    "last_attempt_time"
                ] = event["timestamp"]

                save_tracker(tracker)

        # -----------------------------
        # CORRELATION
        # -----------------------------

        correlation_engine.track_event(
            event
        )

        # -----------------------------
        # RULE DETECTION
        # -----------------------------

        alert = (
            rule_engine.detect_multiple_failed_logins(
                event
            )
        )

        tracker = load_tracker()

        slow_alert = (
            rule_engine.detect_slow_bruteforce(
                event,
                tracker
            )
        )

        very_slow_alert = (
            rule_engine.detect_very_slow_bruteforce(
                event,
                tracker
            )
        )

        # -----------------------------
        # MULTIPLE FAILED LOGIN
        # -----------------------------

        if alert:

            score = risk_engine.update_risk(
                alert["source_ip"],
                rules[
                    "multiple_failed_login"
                ]["risk_score"],
                event["timestamp"]
            )

            alert["risk_score"] = score

            save_alert(alert)

            anomaly = converter.convert(
                alert
            )

            sender.send(anomaly)

            print(f"""
ALERT GENERATED
-------------------
Type       : {alert['alert_type']}
Source IP  : {alert['source_ip']}
Attempts   : {alert['count']}
Severity   : {alert['severity']}
Risk Score : {alert['risk_score']}
""")

        # -----------------------------
        # SLOW BRUTEFORCE
        # -----------------------------

        if slow_alert:

            score = risk_engine.update_risk(
                slow_alert["source_ip"],
                rules[
                    "slow_bruteforce"
                ]["risk_score"],
                event["timestamp"]
            )

            slow_alert[
                "risk_score"
            ] = score

            save_alert(slow_alert)

            anomaly = converter.convert(
                slow_alert
            )

            sender.send(anomaly)

            print(f"""
SLOW BRUTEFORCE ALERT
-------------------
Source IP  : {slow_alert['source_ip']}
Attempts   : {slow_alert['count']}
Severity   : {slow_alert['severity']}
Risk Score : {slow_alert['risk_score']}
""")

        # -----------------------------
        # VERY SLOW BRUTEFORCE
        # -----------------------------

        if very_slow_alert:

            score = risk_engine.update_risk(
                very_slow_alert[
                    "source_ip"
                ],
                rules[
                    "very_slow_bruteforce"
                ]["risk_score"],
                event["timestamp"]
            )

            very_slow_alert[
                "risk_score"
            ] = score

            save_alert(
                very_slow_alert
            )

            anomaly = converter.convert(
                very_slow_alert
            )

            sender.send(anomaly)

            print(f"""
VERY SLOW BRUTEFORCE ALERT
-------------------
Source IP  : {very_slow_alert['source_ip']}
Attempts   : {very_slow_alert['count']}
Severity   : {very_slow_alert['severity']}
Risk Score : {very_slow_alert['risk_score']}
""")

        # -----------------------------
        # HIGH RISK ENTITY
        # -----------------------------

        current_score = (
            risk_engine.get_risk_score(
                event["source_ip"]
            )
        )

        tracker = load_tracker()

        if (
            current_score
            >= rules[
                "final_alert_threshold"
            ]
            and
            not tracker[
                event["source_ip"]
            ]["alerts"][
                "high_risk_alert"
            ]
        ):

            tracker[
                event["source_ip"]
            ]["alerts"][
                "high_risk_alert"
            ] = True

            save_tracker(tracker)

            print(f"""
HIGH RISK ENTITY DETECTED
-------------------
Source IP  : {event['source_ip']}
Risk Score : {current_score}
Status     : Escalated Threat
""")

    except Exception as e:

        print(
            f"\nProcessing Error: {e}"
        )