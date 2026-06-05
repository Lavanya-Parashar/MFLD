import json
import re


def parse_windows_log(log):

    try:

        if isinstance(log, str):

            try:
                outer_log = json.loads(log)

            except:

                match = re.search(
                    r'4625|4672|4624',
                    log
                )

                event_id = (
                    match.group(0)
                    if match
                    else None
                )

                print(
                    f"EVENT ID: {event_id}"
                )
                if event_id == "4625":

                    print(
                        "FAILED LOGIN DETECTED"
                    )

                return {

                    "timestamp": None,

                    "source_ip": None,

                    "username": None,

                    "hostname": None,

                    "event_type":
                        "failed_login"
                        if event_id == "4625"
                        else None,

                    "status":
                        "failure"
                        if event_id == "4625"
                        else None,

                    "log_source":
                        "windows"
                }

        else:

            outer_log = log

        source_ip = outer_log.get(
            "sender_ip"
        )

        message = outer_log.get(
            "message",
            ""
        )

        try:

            raw_event = json.loads(
                message
            )

            event_id = str(
                raw_event.get(
                    "t_event_id"
                )
            )

            timestamp = raw_event.get(
                "@timestamp"
            )

            username = raw_event.get(
                "t_subject_username"
            )

            hostname = raw_event.get(
                "t_hostname"
            )

        except:

            match = re.search(
                r'4625|4672|4624',
                message
            )

            event_id = (
                match.group(0)
                if match
                else None
            )

            timestamp = outer_log.get(
                "recv_timestamp"
            )

            username = None

            hostname = outer_log.get(
                "sender_hostname"
            )

        print(
            f"EVENT ID: {event_id}"
        )

        return {

            "timestamp":
                timestamp,

            "source_ip":
                source_ip,

            "username":
                username,

            "hostname":
                hostname,

            "event_type":
                "failed_login"
                if event_id == "4625"
                else None,

            "status":
                "failure"
                if event_id == "4625"
                else None,

            "log_source":
                "windows"
        }

    except Exception as e:

        print(
            f"Parser Error: {e}"
        )

        return None