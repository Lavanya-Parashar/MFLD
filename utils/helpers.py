import pandas as pd
import json


# Converting CSV to list of dictionaries
def load_csv(file_path):

    df = pd.read_csv(file_path)

    return df.to_dict(orient="records")


# Save generated alerts
def save_alert(alert):

    with open("alerts/alerts.json", "r") as f:
        alerts = json.load(f)

    alerts.append(alert)

    with open("alerts/alerts.json", "w") as f:
        json.dump(alerts, f, indent=4)


# Load tracker state
def load_tracker():

    with open("state/tracker.json", "r") as f:
        return json.load(f)


# Save tracker state
def save_tracker(tracker):

    with open("state/tracker.json", "w") as f:
        json.dump(tracker, f, indent=4)