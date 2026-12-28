#!/var/ossec/framework/python/bin/python3
"""Wazuh integration: forwards one alert to an n8n webhook.

Wazuh calls it as: custom-n8n <alert file> <api key> <hook url> [...]
The webhook token is read from a file, so that ossec.conf holds no secret.
"""
import json
import sys
import time

import requests

TOKEN_FILE = "/var/ossec/etc/n8n_webhook_token"
LOG_FILE = "/var/ossec/logs/integrations.log"


def log(message):
    with open(LOG_FILE, "a") as f:
        f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} custom-n8n: {message}\n")


def main():
    alert_file, hook_url = sys.argv[1], sys.argv[3]
    with open(alert_file) as f:
        alert = json.load(f)
    with open(TOKEN_FILE) as f:
        token = f.read().strip()
    what = f"alert {alert.get('id')} (rule {alert.get('rule', {}).get('id')})"

    for attempt in range(1, 4):
        try:
            r = requests.post(hook_url, json=alert, headers={"X-Lab-Token": token}, timeout=10)
            r.raise_for_status()
            log(f"sent {what}")
            return 0
        except requests.RequestException as e:
            log(f"attempt {attempt} failed for {what}: {e}")
            time.sleep(3)
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        log(f"error: {e!r}")
        sys.exit(1)
