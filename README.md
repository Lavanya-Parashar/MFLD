# MFLD
# Multiple Failed Login Detection Engine

## Overview

This project implements a source-independent security detection engine for identifying multiple failed login attempts and brute-force attacks from Windows Active Directory (AD) and Linux authentication logs.

The system normalizes logs from different sources into a common schema and applies configurable detection rules, correlation logic, risk scoring, alert suppression, and risk decay mechanisms.

---

## Features

* Windows AD log support
* Linux SSH log support
* Source-independent architecture
* Log normalization
* Multiple Failed Login Detection
* Slow Brute Force Detection
* Velocity-Based Risk Scoring
* Risk Accumulation
* Risk Decay
* High Risk Entity Escalation
* Alert Suppression
* Configurable Rules via JSON

---

## Project Structure

multiple_failed_login/

configs/

* rules.json
* mappings.json

parsers/

* windows_parser.py
* linux_parser.py

normalizer/

* normalizer.py

engines/

* rule_engine.py
* correlation_engine.py
* risk_engine.py
* decay_engine.py

state/

* tracker.json

alerts/

* alerts.json

utils/

* helpers.py

data/

* windowtest_logs.csv

main.py

---

## Normalized Event Schema

{
"timestamp": "",
"source_ip": "",
"username": "",
"hostname": "",
"event_type": "",
"status": ""
}

---

## Detection Rules

### Multiple Failed Login

Threshold: 5 failures

Time Window: 10 minutes

Risk Score: +40

Severity: High

### Slow Brute Force

Threshold: 8 failures

Time Window: 6 hours

Risk Score: +30

Severity: Medium

### High Risk Entity

Risk Score Threshold: 100

Severity: Critical

---

## Velocity-Based Risk Scoring

<= 2 minutes → +40

<= 10 minutes → +20

<= 60 minutes → +10

> 60 minutes → +5

---

## Risk Decay

Risk score decays periodically based on configurable parameters defined in rules.json.

---

## Running the Project

python main.py / py main.py

---

## Output

Alerts are generated and stored in:

alerts/alerts.json

State information is maintained in:

state/tracker.json
