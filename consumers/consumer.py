from kafka import KafkaConsumer
import json

def get_consumer():

    return KafkaConsumer(

        "windows_ad_logs",

        bootstrap_servers=[
            "192.168.199.25:9092"
        ],

        auto_offset_reset="latest",

        value_deserializer=lambda x:
            x.decode("utf-8")
    )