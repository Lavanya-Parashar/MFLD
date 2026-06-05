import json

from datetime import datetime
from opensearchpy import OpenSearch


class OpenSearchWriter:

    def __init__(self):

        with open(
            "configs/opensearch.json"
        ) as f:

            config = json.load(f)

        self.client = OpenSearch(
            hosts=[{
                "host": config["host"],
                "port": config["port"]
            }],
            http_auth=(
                config["username"],
                config["password"]
            ),
            use_ssl=False,
            verify_certs=False
        )

    def get_index_name(self):

        today = datetime.now().strftime(
            "%Y.%m.%d"
        )

        return (
            f"siem-anomalies-{today}"
        )

    def send(self, anomaly):

        try:

            index_name = self.get_index_name()

            response = self.client.index(
                index=index_name,
                body=anomaly
            )

            print(
                f"\nOpenSearch Success: "
                f"Index = {index_name}, "
                f"ID = {response['_id']}"
            )

        except Exception as e:

            print(
                f"\nOpenSearch Error: {e}"
            )