def parse_linux_log(log):

    return{
        "timestamp": log.get("timestamp"),
        "source_ip": log.get("source_ip"),
        "username": log.get("username"),
        "hostname": log.get("hostname"),
        "event_type": log.get("event_type"),
        "status": log.get("status"),
        "log_source": "linux"
    }