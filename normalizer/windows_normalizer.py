import json


def normalize_windows_log(raw):

    event = json.loads(
        raw["message"]
    )

    return {

        "platform":
            "windows",

        "event_type":
            event.get("t_logtype"),

        "event_id":
            event.get("t_event_id"),

        "username":
            event.get(
                "t_subject_username"
            ),

        "hostname":
            event.get(
                "t_hostname"
            ),

        "source_ip":
            raw.get(
                "sender_ip"
            ),

        "timestamp":
            event.get(
                "@timestamp"
            )
    }