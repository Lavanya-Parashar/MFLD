def normalize_linux_log(raw):

    return {

        "platform":
            "linux",

        "event_type":
            raw.get(
                "audit_type"
            ),

        "process":
            raw.get(
                "t_comm"
            ),

        "exe":
            raw.get(
                "t_exe"
            ),

        "source_ip":
            raw.get(
                "sender_ip"
            ),

        "hostname":
            raw.get(
                "sender_hostname"
            ),

        "timestamp":
            raw.get(
                "@timestamp"
            )
    }