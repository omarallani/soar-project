#!/var/ossec/framework/python/bin/python3
"""Wazuh integration: forward one alert to a Tracecat workflow webhook.

Wazuh calls it as: custom-tracecat <alert file> <api key> <hook url> [...]
The real Tracecat webhook URL (which includes the workflow id and secret, known
only after the workflow is imported) is read from a file, so ossec.conf holds no
per-workflow secret. If the file is missing or empty, the alert is skipped.
"""
import json
import sys
import time

import requests

URL_FILE = "/var/ossec/etc/tracecat_webhook_url"
LOG_FILE = "/var/ossec/logs/integrations.log"


def log(message):
    with open(LOG_FILE, "a") as f:
        f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} custom-tracecat: {message}\n")


def main():
    alert_file = sys.argv[1]
    with open(alert_file) as f:
        alert = json.load(f)
    try:
        with open(URL_FILE) as f:
            url = f.read().strip()
    except OSError:
        url = ""
    if not url:
        log("no Tracecat webhook URL set yet; skipping")
        return 0

    what = f"alert {alert.get('id')} (rule {alert.get('rule', {}).get('id')})"
    for attempt in range(1, 4):
        try:
            r = requests.post(url, json=alert, timeout=15)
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
