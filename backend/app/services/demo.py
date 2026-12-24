"""The demonstration campaign: one command, synthetic data only.

It yields every verdict except INSUFFICIENT_EVIDENCE, which needs a lab agent that never reported back.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.config import Settings
from backend.app.models import Campaign, Rule
from backend.app.services import campaigns, coverage, rules
from backend.app.services.audit import Actor
from backend.app.services.campaigns import CampaignItem
from backend.app.services.runs import SyntheticOptions

NAME = "Demo: baseline validation"
SEED = 4242

_FAULTS: dict[str, dict[str, object]] = {
    "win-service-install": {"rename_binary": True},
    "win-scheduled-task": {"suppress_alerts": True},
    "win-clear-event-log": {"alert_delay_seconds": 1800},
    "win-local-account": {"drop_feeds": ["security"]},
    "win-lsass-memory": {"drop_feeds": ["process_creation", "process_access", "file_event", "sysmon"]},
    "win-wmi-process-create": {"fail_execution": True},
    "win-powershell-encoded": {"duplicate_alerts": 3},
    "win-certutil-download": {"stray_alert": True},
    "win-shadow-copy-delete": {"clock_skew_seconds": 45},
    "win-uac-bypass-fodhelper": {"bare_alerts": True},
    "win-office-macro": {"blocked": True},
    "win-admin-share": {"program_error": True},
}
_PLAIN = (
    "win-rundll32-proxy", "win-dns-beacon", "win-exfil-ftp", "win-password-guessing", "win-registry-run-key",
    "win-disable-defender", "win-user-discovery", "win-account-discovery", "linux-cron-persistence", "linux-history-clear",
    "linux-system-discovery", "linux-ssh-authorized-key",
)  # fmt: skip


def items() -> list[CampaignItem]:
    faulty = [
        CampaignItem(simulation_id=name, options=SyntheticOptions.model_validate(options))
        for name, options in _FAULTS.items()
    ]
    return faulty + [CampaignItem(simulation_id=name) for name in _PLAIN]


def seed(db: Session, settings: Settings, actor: Actor) -> Campaign | None:
    """Enable the shipped rules and run the campaign. Does nothing when the demo exists already."""
    if db.scalar(select(Campaign.id).where(Campaign.name == NAME)):
        return None
    for rule_id in db.scalars(select(Rule.id).where(Rule.origin == "sigmahq")).all():
        rules.update(db, actor, rule_id, enabled=True, active_version=None)
    campaign = campaigns.create(
        db,
        actor,
        NAME,
        items(),
        description="Synthetic data. Several faults are injected on purpose, so that every kind of verdict occurs.",
        seed=SEED,
    )
    campaigns.run_all(db, settings, actor, campaign)
    coverage.take_snapshot(db, actor, "Demo: before improvements", "synthetic")
    return campaign
