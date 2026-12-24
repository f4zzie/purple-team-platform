"""What has to be configured so that a telemetry feed exists. Used by collection-gap suggestions."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SourceHelp:
    title: str
    steps: str
    config: str
    config_kind: str  # xml | shell | text


_SYSMON = {
    "process_creation": ("Event 1 (ProcessCreate)", '<ProcessCreate onmatch="exclude" />'),
    "network_connection": ("Event 3 (NetworkConnect)", '<NetworkConnect onmatch="exclude" />'),
    "image_load": ("Event 7 (ImageLoad)", '<ImageLoad onmatch="exclude" />'),
    "create_remote_thread": ("Event 8 (CreateRemoteThread)", '<CreateRemoteThread onmatch="exclude" />'),
    "process_access": (
        "Event 10 (ProcessAccess)",
        '<ProcessAccess onmatch="include"><TargetImage condition="end with">lsass.exe</TargetImage></ProcessAccess>',
    ),
    "file_event": ("Event 11 (FileCreate)", '<FileCreate onmatch="exclude" />'),
    "registry_add": ("Event 12 (RegistryEvent)", '<RegistryEvent onmatch="exclude" />'),
    "registry_set": ("Event 13 (RegistryEvent)", '<RegistryEvent onmatch="exclude" />'),
    "registry_event": ("Events 12-14 (RegistryEvent)", '<RegistryEvent onmatch="exclude" />'),
    "pipe_created": ("Events 17/18 (PipeEvent)", '<PipeEvent onmatch="exclude" />'),
    "wmi_event": ("Events 19-21 (WmiEvent)", '<WmiEvent onmatch="exclude" />'),
    "dns_query": ("Event 22 (DnsQuery)", '<DnsQuery onmatch="exclude" />'),
    "file_delete": ("Event 23 (FileDelete)", '<FileDelete onmatch="exclude" />'),
}

_CHANNELS = {
    "security": "Security",
    "system": "System",
    "windefend": "Microsoft-Windows-Windows Defender/Operational",
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational",
}


def _wazuh(channel: str) -> str:
    return (
        "<!-- ossec.conf on the agent -->\n<localfile>\n"
        f"  <location>{channel}</location>\n  <log_format>eventchannel</log_format>\n</localfile>"
    )


def describe(platform: str, category: str | None, service: str | None) -> SourceHelp:
    if platform == "windows" and category in _SYSMON:
        event, element = _SYSMON[category]
        return SourceHelp(
            f"Sysmon {event}",
            "Enable the event in the Sysmon configuration, load it with 'sysmon64 -c <file>', and make sure the "
            "agent forwards the Sysmon channel. Add exclusions for noisy programs after checking the volume.",
            f'<!-- Sysmon configuration -->\n<EventFiltering>\n  <RuleGroup groupRelation="or">\n    {element}\n'
            f"  </RuleGroup>\n</EventFiltering>\n\n{_wazuh(_CHANNELS['sysmon'])}",
            "xml",
        )
    if platform == "windows" and category in ("ps_script", "ps_module"):
        name = "ScriptBlockLogging" if category == "ps_script" else "ModuleLogging"
        return SourceHelp(
            f"PowerShell {name}",
            "Switch on the logging policy and forward the PowerShell operational channel.",
            f"reg add HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\{name} /v Enable{name} /t REG_DWORD /d 1 /f\n\n"
            + _wazuh(_CHANNELS["powershell"]),
            "text",
        )
    if platform == "windows" and service in _CHANNELS:
        extra = ""
        if service == "security":
            extra = (
                'auditpol /set /subcategory:"Logon" /success:enable /failure:enable\n'
                'auditpol /set /subcategory:"User Account Management" /success:enable\n'
                'auditpol /set /subcategory:"Other Object Access Events" /success:enable\n\n'
            )
        return SourceHelp(
            f"Windows channel {_CHANNELS[service]}",
            "Check that the audit policy produces the event and that the agent forwards the channel.",
            extra + _wazuh(_CHANNELS[service]),
            "text",
        )
    if platform == "linux":
        if category == "file_event":
            rule = "-w /etc/cron.d -p wa -k persistence\n-w /root/.ssh -p wa -k persistence"
        else:
            rule = "-a always,exit -F arch=b64 -S execve -k exec"
        return SourceHelp(
            "Sysmon for Linux or auditd",
            "Collect process and file events with Sysmon for Linux, or load the audit rules below, and forward the log.",
            f"# /etc/audit/rules.d/purple-team.rules\n{rule}\n\n<!-- ossec.conf on the agent -->\n<localfile>\n"
            "  <location>/var/log/audit/audit.log</location>\n  <log_format>audit</log_format>\n</localfile>",
            "text",
        )
    feed = "/".join(p for p in (category, service) if p)
    return SourceHelp(
        f"Log source {feed}",
        "No built-in guidance exists for this source. Check that it is produced on the host and forwarded.",
        "",
        "text",
    )
