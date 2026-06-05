import requests
import json


class AnomalySender:

    def __init__(self):

        with open(
            "configs/api_config.json"
        ) as f:

            config = json.load(f)

        self.base_url = config["base_url"]
        self.api_key = config["api_key"]

    def send(self, anomaly):

        try:

            response = requests.post(

                f"{self.base_url}/api/v1/anomalies",

                headers={
                    "Content-Type":
                        "application/json",

                    "X-API-Key":
                        self.api_key
                },

                json=anomaly,

                timeout=30
            )

            if response.status_code not in [200 , 201]:

                print(
                    f"HTTP {response.status_code}"
                )

                print(
                    response.text
                )

                return

            print(
                f"\nAnomaly Ingested: "
                f"{response.json()['anomaly_id']}"
            )

        except requests.exceptions.Timeout:

            print(
                "\nAPI Timeout"
            )

        except requests.exceptions.ConnectionError:

            print(
                "\nAPI Unreachable"
            )

        except requests.exceptions.HTTPError as e:

            print(
                f"\nHTTP Error: {e}"
            )

        except Exception as e:

            print(
                f"\nUnexpected Error: {e}"
            )