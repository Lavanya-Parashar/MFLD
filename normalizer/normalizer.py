REQUIRED_FIELDS=[
    "timestamp",
    "source_ip",
    "username",
    "event_type"
]

def validate_event(event):

    for field in REQUIRED_FIELDS:

        if field not in event:
            return False
        
    return True