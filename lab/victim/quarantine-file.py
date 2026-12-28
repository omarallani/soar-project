#!/var/ossec/framework/python/bin/python3
"""Wazuh active-response: quarantine a downloaded file and remove any cron
persistence that refers to it. Triggered from the n8n workflow through the
Wazuh API, after the analyst approves. Receives the AR JSON on stdin.

The alert passed by the workflow carries data.file_path. Only files under a
small allow-list of directories are touched, so a crafted path cannot make
this move an arbitrary system file.
"""
import json
import os
import shutil
import sys
import time

LOG = "/var/ossec/logs/active-responses.log"
QUARANTINE = "/var/quarantine"
FILE_ROOTS = ("/srv/downloads", "/tmp", "/home")
CRON_DIRS = ("/etc/cron.d", "/var/spool/cron/crontabs", "/var/spool/cron")


def log(msg):
    with open(LOG, "a") as f:
        f.write(time.strftime("%Y/%m/%d %H:%M:%S") + " quarantine-file: " + msg + "\n")


def under(path, roots):
    rp = os.path.realpath(path)
    return rp if any(rp == r or rp.startswith(r + "/") for r in roots) else None


def main():
    try:
        data = json.loads(sys.stdin.readline() or "{}")
    except ValueError as e:
        log("invalid input: %r" % e)
        return 1

    if data.get("command") != "add":
        log("command=%s, nothing to do" % data.get("command"))
        return 0

    info = data.get("parameters", {}).get("alert", {}).get("data", {})
    file_path = info.get("file_path", "")
    done = []

    if file_path:
        rp = under(file_path, FILE_ROOTS)
        if rp and os.path.isfile(rp):
            os.makedirs(QUARANTINE, mode=0o700, exist_ok=True)
            dest = os.path.join(QUARANTINE, "%d-%s" % (int(time.time()), os.path.basename(rp)))
            shutil.move(rp, dest)
            os.chmod(dest, 0o000)
            log("quarantined %s -> %s" % (rp, dest))
            done.append("file")

            name = os.path.basename(rp)
            for d in CRON_DIRS:
                if not os.path.isdir(d):
                    continue
                for entry in os.listdir(d):
                    p = os.path.join(d, entry)
                    try:
                        if not os.path.isfile(p):
                            continue
                        content = open(p, errors="ignore").read()
                        if name in content or rp in content:
                            os.remove(p)
                            log("removed cron persistence %s" % p)
                            done.append("cron:" + entry)
                    except OSError as e:
                        log("could not inspect %s: %r" % (p, e))
        else:
            log("file not quarantined (not found or outside allow-list): %s" % file_path)

    log("done: %s" % (", ".join(done) or "nothing"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
