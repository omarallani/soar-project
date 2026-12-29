# Deliberately weak endpoint, only for the isolated lab networks.
FROM ubuntu:22.04
ARG WAZUH_VERSION=4.14.9-1
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg cron iptables lsb-release openssh-server procps rsyslog \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
      | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
      > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update \
 && WAZUH_MANAGER=wazuh.manager apt-get install -y wazuh-agent=${WAZUH_VERSION} \
 && rm -rf /var/lib/apt/lists/*

# SSH with password logins; log to /var/log/auth.log through rsyslog
RUN mkdir -p /run/sshd /srv/downloads /var/www/html \
 && printf 'PasswordAuthentication yes\nPermitRootLogin no\nMaxAuthTries 3\n' > /etc/ssh/sshd_config.d/lab.conf \
 && sed -i 's/^session\s\+required\s\+pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd /etc/pam.d/cron \
 && sed -i -e '/imklog/d' -e 's/^\$RepeatedMsgReduction on/$RepeatedMsgReduction off/' /etc/rsyslog.conf \
 && grep -q '^\$RepeatedMsgReduction off' /etc/rsyslog.conf \
 && rm -f /etc/ssh/ssh_host_*

# Weak on purpose: scenario 1 guesses this password. Lab use only.
RUN useradd -m -s /bin/bash webadmin && echo 'webadmin:sunshine' | chpasswd

COPY quarantine-file /var/ossec/active-response/bin/quarantine-file
COPY ossec.conf /opt/lab/ossec.conf
COPY entrypoint.sh /entrypoint.sh
CMD ["bash", "/entrypoint.sh"]
