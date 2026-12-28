#!/bin/bash
# Starts the endpoint services, then follows the agent log.
set -e
ssh-keygen -A >/dev/null
touch /var/log/auth.log /var/log/syslog
chown syslog:adm /var/log/auth.log /var/log/syslog
rm -f /run/rsyslogd.pid /run/crond.pid
rsyslogd
cron
/usr/sbin/sshd

# /var/ossec/etc is a volume (it keeps the agent key), so refresh the config here
install -o root -g wazuh -m 660 /opt/lab/ossec.conf /var/ossec/etc/ossec.conf
rm -f /var/ossec/var/run/*.pid
# the quarantine active-response must be executable and owned correctly
if [ -f /var/ossec/active-response/bin/quarantine-file ]; then
  chown root:wazuh /var/ossec/active-response/bin/quarantine-file
  chmod 750 /var/ossec/active-response/bin/quarantine-file
fi
/var/ossec/bin/wazuh-control start
exec tail -n 0 -F /var/ossec/logs/ossec.log
