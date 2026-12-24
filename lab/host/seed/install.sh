#!/bin/sh
# Runs once in the virtual machine: the sensor (auditd), the Wazuh agent, a real control (AppArmor), the lab agent.
set -eu
seed=/mnt/seed
systemctl disable --now ssh.socket ssh.service unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
export DEBIAN_FRONTEND=noninteractive WAZUH_MANAGER=manager.ptp-lab.test WAZUH_AGENT_NAME=ptp-lab-host
dpkg -i "$seed"/debs/*.deb

install -m 0640 "$seed/exec.rules" /etc/audit/rules.d/exec.rules
augenrules --load
systemctl enable --now auditd

useradd --system --no-create-home --shell /usr/sbin/nologin ptp-agent
install -d -m 0755 /opt/ptp /opt/ptp/tests
install -m 0755 "$seed/ptp-agent" /opt/ptp/ptp-agent
install -m 0644 "$seed"/agent/agent.json "$seed"/agent/allowlist.json /opt/ptp/
install -m 0640 -g ptp-agent "$seed/agent/token" /opt/ptp/token
install -m 0644 "$seed"/agent/tests/*.json /opt/ptp/tests/
install -m 0644 "$seed/apparmor-ptp-agent" /etc/apparmor.d/ptp-agent
apparmor_parser -r /etc/apparmor.d/ptp-agent
install -m 0644 "$seed/ptp-agent.service" /etc/systemd/system/ptp-agent.service

# Only the audit log is of interest here, so the scans that would fill the lab with other records are off.
conf=/var/ossec/etc/ossec.conf
sed -i '/<rootcheck>/,/<\/rootcheck>/s/<disabled>no/<disabled>yes/; /<syscheck>/,/<\/syscheck>/s/<disabled>no/<disabled>yes/; /<sca>/,/<\/sca>/s/<enabled>yes/<enabled>no/; /<wodle name="syscollector">/,/<\/wodle>/s/<disabled>no/<disabled>yes/' $conf
cat "$seed/audit-localfile.xml" >> $conf
systemctl daemon-reload
systemctl enable --now wazuh-agent
systemctl enable --now ptp-agent
echo "PTP-LAB-HOST READY: kernel $(uname -r), $(auditctl -s | head -1), $(aa-status --enabled && echo AppArmor on)"
auditctl -l
