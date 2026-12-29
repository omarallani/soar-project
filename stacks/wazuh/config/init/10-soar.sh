#!/bin/bash
# Run by the Wazuh container before Wazuh starts: permissions of our own files.
set -e
chown root:wazuh /var/ossec/integrations/custom-n8n /var/ossec/integrations/custom-n8n2
chmod 750 /var/ossec/integrations/custom-n8n /var/ossec/integrations/custom-n8n2
chown wazuh:wazuh /var/ossec/etc/rules/soar_rules.xml
chmod 660 /var/ossec/etc/rules/soar_rules.xml
( umask 027; printf '%s' "$N8N_WEBHOOK_TOKEN" > /var/ossec/etc/n8n_webhook_token )
chown root:wazuh /var/ossec/integrations/custom-tracecat 2>/dev/null || true
chmod 750 /var/ossec/integrations/custom-tracecat 2>/dev/null || true
chown root:wazuh /var/ossec/etc/n8n_webhook_token
( umask 027; printf '%s' "${TRACECAT_WEBHOOK_URL:-}" > /var/ossec/etc/tracecat_webhook_url )
chown root:wazuh /var/ossec/etc/tracecat_webhook_url
