"""Benign activity: noise for synthetic runs, and the fixed baseline that candidate rules must not hit.

The entries include administrative commands that resemble attacks on purpose. A candidate that only
separates an attack from idle desktops would be worthless.
"""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any

from engine.events import Event
from engine.normalize import windows
from engine.scenarios.records import Process, RecordFactory

S = "C:\\Windows\\System32\\"
PS = S + "WindowsPowerShell\\v1.0\\powershell.exe"
EXPLORER, SERVICES, SVCHOST = "C:\\Windows\\explorer.exe", S + "services.exe", S + "svchost.exe"
CMD = S + "cmd.exe"

# (parent image, image, original file name, command line)
WINDOWS_PROCESSES: tuple[tuple[str, str, str, str], ...] = (
    (
        EXPLORER,
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        "chrome.exe",
        '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --profile-directory=Default',
    ),
    (
        EXPLORER,
        "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
        "WinWord.exe",
        '"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" /n "C:\\Users\\jdoe\\Documents\\minutes.docx"',
    ),
    (
        EXPLORER,
        "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
        "Outlook.exe",
        '"C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE"',
    ),
    (
        EXPLORER,
        "C:\\Windows\\System32\\notepad.exe",
        "NOTEPAD.EXE",
        '"C:\\Windows\\System32\\notepad.exe" C:\\Users\\jdoe\\notes.txt',
    ),
    (SERVICES, SVCHOST, "svchost.exe", S + "svchost.exe -k netsvcs -p -s Schedule"),
    (SERVICES, SVCHOST, "svchost.exe", S + "svchost.exe -k LocalServiceNetworkRestricted -p -s EventLog"),
    (SVCHOST, S + "taskhostw.exe", "taskhostw.exe", "taskhostw.exe Install $(Arg0)"),
    (SVCHOST, S + "wbem\\WmiPrvSE.exe", "Wmiprvse.exe", S + "wbem\\wmiprvse.exe -secured -Embedding"),
    (SVCHOST, S + "dllhost.exe", "dllhost.exe", S + "DllHost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}"),
    (SVCHOST, S + "RuntimeBroker.exe", "RuntimeBroker.exe", S + "RuntimeBroker.exe -Embedding"),
    (EXPLORER, PS, "PowerShell.EXE", f'"{PS}" -NoLogo'),
    (SVCHOST, PS, "PowerShell.EXE", f'"{PS}" -NoProfile -ExecutionPolicy AllSigned -File C:\\Admin\\inventory.ps1'),
    (
        "C:\\Program Files\\ManagementAgent\\agent.exe",
        PS,
        "PowerShell.EXE",
        "powershell.exe -NonInteractive -NoProfile -File C:\\ProgramData\\ManagementAgent\\compliance.ps1",
    ),
    (CMD, S + "schtasks.exe", "schtasks.exe", "schtasks /query /fo LIST /v"),
    (CMD, S + "schtasks.exe", "schtasks.exe", 'schtasks /run /tn "Backup\\Nightly"'),
    (CMD, S + "reg.exe", "reg.exe", 'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" /v ProductName'),
    (CMD, S + "reg.exe", "reg.exe", "reg add HKCU\\Software\\Contoso\\Viewer /v Theme /t REG_SZ /d dark /f"),
    (CMD, S + "sc.exe", "sc.exe", "sc query wuauserv"),
    (CMD, S + "net.exe", "net.exe", "net use Z: \\\\fileserver\\projects /persistent:yes"),
    (CMD, S + "net.exe", "net.exe", "net time \\\\dc01"),
    (CMD, S + "net.exe", "net.exe", "net start"),
    (CMD, S + "ipconfig.exe", "ipconfig.exe", "ipconfig /flushdns"),
    (CMD, S + "PING.EXE", "ping.exe", "ping -n 4 fileserver"),
    (CMD, S + "wevtutil.exe", "wevtutil.exe", "wevtutil qe System /c:20 /f:text"),
    (CMD, S + "vssadmin.exe", "VSSADMIN.EXE", "vssadmin list shadows"),
    (CMD, S + "certutil.exe", "CertUtil.exe", "certutil -verify C:\\Admin\\root-ca.cer"),
    (CMD, S + "certutil.exe", "CertUtil.exe", "certutil -hashfile C:\\Admin\\installer.msi SHA256"),
    (
        EXPLORER,
        S + "rundll32.exe",
        "RUNDLL32.EXE",
        '"C:\\Windows\\system32\\rundll32.exe" C:\\Windows\\system32\\shell32.dll,Control_RunDLL C:\\Windows\\system32\\main.cpl',
    ),
    (SVCHOST, S + "rundll32.exe", "RUNDLL32.EXE", S + "rundll32.exe C:\\Windows\\System32\\PcaSvc.dll,PcaPatchSdbTask"),
    (
        EXPLORER,
        "C:\\Program Files\\7-Zip\\7zFM.exe",
        "7zFM.exe",
        '"C:\\Program Files\\7-Zip\\7zFM.exe" C:\\Users\\jdoe\\Downloads\\report.zip',
    ),
    (
        "C:\\Program Files\\BackupTool\\backup.exe",
        "C:\\Program Files\\7-Zip\\7z.exe",
        "7z.exe",
        "7z.exe a -mx1 D:\\backup\\share.7z D:\\share",
    ),
    (CMD, S + "whoami.exe", "whoami.exe", "whoami"),
    (CMD, S + "tasklist.exe", "tasklist.exe", "tasklist /svc"),
    (CMD, S + "ftp.exe", "ftp.exe", "ftp ftp.partner.example"),
    (SERVICES, S + "msiexec.exe", "msiexec.exe", S + "msiexec.exe /V"),
    (EXPLORER, S + "mmc.exe", "mmc.exe", '"C:\\Windows\\system32\\mmc.exe" "C:\\Windows\\system32\\services.msc" /s'),
    (CMD, S + "wbem\\WMIC.exe", "wmic.exe", "wmic logicaldisk get size,freespace,caption"),
    (CMD, S + "net.exe", "net.exe", "net user jdoe /domain"),
    (CMD, S + "net.exe", "net.exe", 'net stop "Print Spooler"'),
    (
        "C:\\Program Files\\ManagementAgent\\agent.exe",
        CMD,
        "Cmd.Exe",
        "cmd.exe /c C:\\ProgramData\\ManagementAgent\\collect.cmd",
    ),
    (EXPLORER, CMD, "Cmd.Exe", '"C:\\Windows\\system32\\cmd.exe"'),
    (
        "C:\\Program Files\\ManagementAgent\\agent.exe",
        PS,
        "PowerShell.EXE",
        'powershell.exe -NoProfile -Command "Get-Service | ConvertTo-Json"',
    ),
    ("C:\\Program Files\\ManagementAgent\\agent.exe", S + "systeminfo.exe", "sysinfo.exe", "systeminfo /fo csv"),
    (CMD, S + "findstr.exe", "FINDSTR.EXE", 'findstr /i "error" C:\\Logs\\app.log'),
)

LINUX_PROCESSES: tuple[tuple[str, str, str], ...] = (
    ("/usr/lib/systemd/systemd", "/usr/sbin/cron", "/usr/sbin/cron -f"),
    ("/usr/sbin/cron", "/usr/bin/dash", "/bin/sh -c run-parts --report /etc/cron.hourly"),
    ("/usr/lib/systemd/systemd", "/usr/sbin/sshd", "sshd: /usr/sbin/sshd -D [listener]"),
    ("/usr/bin/bash", "/usr/bin/ls", "ls -la /srv"),
    ("/usr/bin/bash", "/usr/bin/tail", "tail -f /var/log/syslog"),
    ("/usr/bin/bash", "/usr/bin/apt-get", "apt-get update"),
    ("/usr/bin/bash", "/usr/bin/systemctl", "systemctl status nginx"),
    ("/usr/bin/bash", "/usr/bin/crontab", "crontab -l"),
    ("/usr/bin/bash", "/usr/bin/df", "df -h"),
    ("/usr/bin/bash", "/usr/bin/ssh-keygen", "ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub"),
    ("/usr/lib/systemd/systemd", "/usr/bin/logrotate", "/usr/sbin/logrotate /etc/logrotate.conf"),
    ("/usr/bin/bash", "/usr/bin/tee", "tee -a /srv/app/deploy.log"),
    ("/usr/bin/bash", "/usr/bin/tar", "tar -czf /backup/etc.tar.gz /etc"),
    ("/usr/bin/bash", "/usr/bin/ps", "ps -u www-data"),
    ("/usr/bin/bash", "/usr/bin/id", "id -u"),
    ("/usr/bin/dash", "/usr/bin/uname", "uname -r"),
)

_REGISTRY = (
    (EXPLORER, "HKU\\S-1-5-21-1004336348-1177238915-682003330-1104\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StreamMRU\\MRUListEx", "Binary Data"),
    (SVCHOST, "HKLM\\System\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\SequenceNumber", "DWORD (0x0000001c)"),
    ("C:\\Program Files\\Microsoft OneDrive\\OneDriveSetup.exe", "HKU\\S-1-5-21-1004336348-1177238915-682003330-1104\\Software\\Microsoft\\OneDrive\\Version", "24.226.1110.0004"),
    (SERVICES, "HKLM\\System\\CurrentControlSet\\Services\\WinDefend\\Start", "DWORD (0x00000002)"),
)  # fmt: skip

_FILES = (
    ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "C:\\Users\\jdoe\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\data_1"),
    ("C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "C:\\Users\\jdoe\\Documents\\~$minutes.docx"),
    (SVCHOST, "C:\\Windows\\Prefetch\\CHROME.EXE-5FE9909D.pf"),
    ("C:\\Program Files\\BackupTool\\backup.exe", "D:\\backup\\share.7z"),
)  # fmt: skip

_LINUX_FILES = (
    ("/usr/bin/apt-get", "/var/lib/apt/lists/lock"),
    ("/usr/bin/dpkg", "/etc/cron.daily/logrotate"),
    ("/usr/bin/tee", "/srv/app/deploy.log"),
)

_NETWORK = (
    ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "198.51.100.20", 443, "cdn.example.com"),
    ("C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "198.51.100.31", 443, "mail.example.com"),
    (SVCHOST, "10.10.20.5", 53, "dc01.lab.example"),
    (S + "ftp.exe", "198.51.100.77", 21, "ftp.partner.example"),
)

_DNS = (
    ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "www.example.com"),
    (SVCHOST, "time.windows.com"),
    ("C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "autodiscover.example.com"),
)


# Benign records of the Windows channels: (channel, provider, event id, data)
_SECURITY, _SYSTEM = "Security", "System"
_AUDITING, _SCM = "Microsoft-Windows-Security-Auditing", "Service Control Manager"
_DEFENDER = "Microsoft-Windows-Windows Defender"
WINDOWS_CHANNEL_EVENTS: tuple[tuple[str, str, int, dict[str, str]], ...] = (
    (_SECURITY, _AUDITING, 4624, {"TargetUserName": "jdoe", "LogonType": "2", "IpAddress": "127.0.0.1"}),
    (_SECURITY, _AUDITING, 4624, {"TargetUserName": "svc-backup", "LogonType": "3", "IpAddress": "10.10.20.30"}),
    (_SECURITY, _AUDITING, 4625, {"TargetUserName": "jdoe", "LogonType": "3", "Status": "0xc000006d", "SubStatus": "0xc000006a", "IpAddress": "10.10.20.12"}),
    (_SECURITY, _AUDITING, 4634, {"TargetUserName": "jdoe", "LogonType": "3"}),
    (_SECURITY, _AUDITING, 4672, {"SubjectUserName": "SYSTEM"}),
    (_SECURITY, _AUDITING, 4698, {"SubjectUserName": "SYSTEM", "TaskName": "\\GoogleUpdateTaskMachineCore", "TaskContent": "<Task><Actions><Exec><Command>C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe</Command></Exec></Actions></Task>"}),
    (_SYSTEM, _SCM, 7036, {"param1": "Windows Update", "param2": "running"}),
    (_SYSTEM, _SCM, 7045, {"ServiceName": "ManagementAgent", "ImagePath": "C:\\Program Files\\ManagementAgent\\agent.exe", "StartType": "auto start"}),
    (_DEFENDER + "/Operational", _DEFENDER, 1000, {"Scan Type": "Antimalware"}),
    (_DEFENDER + "/Operational", _DEFENDER, 2000, {"Current Signature Version": "1.421.100.0"}),
)  # fmt: skip

# (source image, target image, granted access)
_ACCESS = (
    ("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe", S + "lsass.exe", "0x1000"),
    (S + "wbem\\WmiPrvSE.exe", S + "lsass.exe", "0x1400"),
    (S + "svchost.exe", S + "lsass.exe", "0x1000"),
    (EXPLORER, "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "0x1410"),
)


def _other(image: str, factory: RecordFactory, user: str) -> Process:
    return Process(factory.guid(), factory.pid(), image, image, user)


def benign_records(factory: RecordFactory, start: datetime, seconds: float, count: int) -> list[dict[str, Any]]:
    """`count` benign records spread over the period. None of them descends from the test runner."""
    rng = factory.rng
    out = []
    for _ in range(count):
        when = start + timedelta(seconds=rng.uniform(0, max(seconds, 0.001)))
        out.append(_one(factory, when, rng.random()))
    return out


def _one(factory: RecordFactory, when: datetime, dice: float) -> dict[str, Any]:
    rng = factory.rng
    if factory.platform == "linux":
        if dice < 0.8:
            parent, image, line = rng.choice(LINUX_PROCESSES)
            return factory.process(when, image, line, _other(parent, factory, "root"), user="root")[0]
        image, path = rng.choice(_LINUX_FILES)
        return factory.sysmon(when, 11, factory.actor(_other(image, factory, "root")) | {"TargetFilename": path})
    if dice < 0.6:
        parent, image, original, line = rng.choice(WINDOWS_PROCESSES)
        return factory.process(when, image, line, _other(parent, factory, factory.user), original=original)[0]
    if dice < 0.7:
        image, key, details = rng.choice(_REGISTRY)
        data = {"EventType": "SetValue", "TargetObject": key, "Details": details}
        return factory.sysmon(when, 13, factory.actor(_other(image, factory, factory.user)) | data)
    if dice < 0.8:
        image, path = rng.choice(_FILES)
        return factory.sysmon(when, 11, factory.actor(_other(image, factory, factory.user)) | {"TargetFilename": path})
    if dice < 0.9:
        image, address, port, name = rng.choice(_NETWORK)
        return network(factory, when, _other(image, factory, factory.user), address, port, name)
    image, name = rng.choice(_DNS)
    data = {"QueryName": name, "QueryStatus": "0", "QueryResults": "::ffff:198.51.100.20;"}
    return factory.sysmon(when, 22, factory.actor(_other(image, factory, factory.user)) | data)


def network(
    factory: RecordFactory, when: datetime, proc: Process, address: str, port: int, name: str = ""
) -> dict[str, Any]:
    data = {
        "Protocol": "tcp",
        "Initiated": "true",
        "SourceIsIpv6": "false",
        "SourceIp": "10.10.20.11",
        "SourceHostname": factory.host,
        "SourcePort": factory.rng.randrange(49_152, 65_535),
        "DestinationIsIpv6": "false",
        "DestinationIp": address,
        "DestinationHostname": name,
        "DestinationPort": port,
    }
    return factory.sysmon(when, 3, factory.actor(proc) | data)


@lru_cache(maxsize=2)
def baseline_events(platform: str) -> tuple[Event, ...]:
    """The fixed benign baseline: every known benign process once, plus a seeded mix."""
    rng = random.Random(20_240_101)  # noqa: S311 - reproducible test data, not a secret
    user = "LAB\\jdoe" if platform == "windows" else "root"
    factory = RecordFactory(rng, "BASELINE-01", platform, user)
    start = datetime(2024, 1, 1, 8, tzinfo=UTC)
    records = []
    if platform == "windows":
        for index, (parent, image, original, line) in enumerate(WINDOWS_PROCESSES):
            when = start + timedelta(seconds=index)
            records.append(factory.process(when, image, line, _other(parent, factory, user), original=original)[0])
        for index, (channel, provider, event_id, data) in enumerate(WINDOWS_CHANNEL_EVENTS):
            when = start + timedelta(minutes=5, seconds=index)
            records.append(factory.record(when, event_id, dict(data), channel=channel, provider=provider))
        for index, (source, target, access) in enumerate(_ACCESS):
            when = start + timedelta(minutes=6, seconds=index)
            actor = _other(source, factory, user)
            data = {"SourceProcessGUID": actor.guid, "SourceProcessId": str(actor.pid), "SourceImage": source}
            records.append(factory.sysmon(when, 10, data | {"TargetImage": target, "GrantedAccess": access}))
    else:
        for index, (parent, image, line) in enumerate(LINUX_PROCESSES):
            when = start + timedelta(seconds=index)
            records.append(factory.process(when, image, line, _other(parent, factory, user))[0])
    records += benign_records(factory, start, 28_800, 260)
    return tuple(windows.normalise(windows.from_json(r), r, source="synthetic") for r in records)
