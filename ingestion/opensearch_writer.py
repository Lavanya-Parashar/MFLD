import json

from opensearchpy import OpenSearch


class OpenSearchWriter:

    def __init__(self):

        with open(
            "configs/opensearch.json"
        ) as f:

            config = json.load(f)

        self.index_name = config["index_name"]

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

    def send(self, anomaly):

        try:

            response = self.client.index(
                index=self.index_name,
                body=anomaly
            )

            print(
                f"\nOpenSearch Success: "
                f"{response['_id']}"
            )

        except Exception as e:

            print(
                f"\nOpenSearch Error: {e}"
            )