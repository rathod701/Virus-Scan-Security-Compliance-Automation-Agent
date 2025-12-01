"""Static sample data to drive the offline prototype."""
from __future__ import annotations

from datetime import datetime, timezone

from .models import LicenseInfo, ProtectionStatus, ScanInfo, ThreatEvent, UpdateStatus, UserMetadata


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value).astimezone(timezone.utc)


SAMPLE_USERS = [
    UserMetadata("Ava Patel", "Finance Manager", "avn-fin-01", "AVN-FIN-01"),
    UserMetadata("Liam Becker", "Sales Director", "avn-sales-02", "AVN-SALES-02"),
    UserMetadata("Emma Rossi", "HR Specialist", "avn-hr-03", "AVN-HR-03"),
    UserMetadata("Noah Zhang", "IT Support", "avn-it-04", "AVN-IT-04"),
    UserMetadata("Sophia Martinez", "Legal Counsel", "avn-legal-05", "AVN-LEGAL-05"),
    UserMetadata("Ethan Kim", "Operations Analyst", "avn-ops-06", "AVN-OPS-06"),
    UserMetadata("Mia Laurent", "Marketing Lead", "avn-mkt-07", "AVN-MKT-07"),
]


LICENSE = LicenseInfo(
    status="OK",
    expires_on=_dt("2026-03-15T00:00:00+00:00"),
    license_id="EAV-1234-5678",
)


ENDPOINT_TELEMETRY = {
    "avn-fin-01": dict(
        protection=ProtectionStatus(
            message="You are protected",
        ),
        update=UpdateStatus(_dt("2025-12-01T06:12:00+00:00"), "Success"),
        scan=ScanInfo("Full", _dt("2025-11-30T23:15:00+00:00"), 0, 0, "Completed"),
        threats=[],
        warnings=[],
    ),
    "avn-sales-02": dict(
        protection=ProtectionStatus(
            message="Security alert",
            modules_up_to_date=False,
            issues=["ModUpdateNeeded"],
        ),
        update=UpdateStatus(_dt("2025-11-28T23:17:00+00:00"), "Modules outdated"),
        scan=ScanInfo("Quick", _dt("2025-11-26T08:44:00+00:00"), 0, 0, "Completed"),
        threats=[],
        warnings=["Module update pending"],
    ),
    "avn-hr-03": dict(
        protection=ProtectionStatus(
            message="You are protected",
        ),
        update=UpdateStatus(_dt("2025-12-01T05:55:00+00:00"), "Success"),
        scan=ScanInfo("Full", _dt("2025-11-29T21:10:00+00:00"), 0, 0, "Completed"),
        threats=[],
        warnings=[],
    ),
    "avn-it-04": dict(
        protection=ProtectionStatus(
            message="Security alert",
            realtime_enabled=False,
            modules_up_to_date=True,
            issues=["Ekrn service stopped"],
        ),
        update=UpdateStatus(_dt("2025-12-01T04:58:00+00:00"), "Success"),
        scan=ScanInfo("On-demand", _dt("2025-12-01T05:05:00+00:00"), 1, 1, "Aborted"),
        threats=[
            ThreatEvent(_dt("2025-12-01T05:02:00+00:00"), "Win32/Injector.CCY", "critical", "quarantined"),
        ],
        warnings=["Manual remediation required"],
    ),
    "avn-legal-05": dict(
        protection=ProtectionStatus(
            message="Warning",
            needs_restart=True,
        ),
        update=UpdateStatus(_dt("2025-12-01T02:43:00+00:00"), "Success"),
        scan=ScanInfo("Full", _dt("2025-11-24T11:33:00+00:00"), 0, 0, "Completed"),
        threats=[],
        warnings=["NeedsRestart"],
    ),
    "avn-ops-06": dict(
        protection=ProtectionStatus(
            message="You are protected",
        ),
        update=UpdateStatus(_dt("2025-12-01T06:05:00+00:00"), "Success"),
        scan=ScanInfo("Weekly", _dt("2025-11-30T04:12:00+00:00"), 0, 0, "Completed"),
        threats=[],
        warnings=[],
    ),
    "avn-mkt-07": dict(
        protection=ProtectionStatus(
            message="You are protected",
        ),
        update=UpdateStatus(_dt("2025-12-01T03:47:00+00:00"), "Success"),
        scan=ScanInfo("Quick", _dt("2025-11-30T10:55:00+00:00"), 0, 0, "Completed"),
        threats=[
            ThreatEvent(_dt("2025-11-27T14:11:00+00:00"), "PUA/Toolbar", "warning", "removed"),
        ],
        warnings=[],
    ),
}
