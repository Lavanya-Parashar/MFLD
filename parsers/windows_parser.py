def parse_windows_log(log):

    normalized = {
        "timestamp": log.get("timestamp"),
        "source_ip": log.get("source_ip"),
        "username": log.get("username"),
        "hostname": log.get("hostname"),
        "event_type": None,
        "status": log.get("status"),
        "log_source": "windows"
    }

    #Map event ID 
    if str(log.get("event_id")) == "4625":
        normalized["event_type"] = "failed_login" 
    
    return normalized