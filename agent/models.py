"""Data models for the Security Compliance Automation Agent."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional


@dataclass(slots=True)
class UserMetadata:
    """Minimal HR/AD style mapping for an endpoint user."""

    name: str
    designation: str
    hostname: str
    pc_name: str


@dataclass(slots=True)
class ProtectionStatus:
    """Represents the high-level response from ``ermm.exe get protection-status``."""

    message: str
    realtime_enabled: bool = True
    modules_up_to_date: bool = True
    needs_restart: bool = False
    activated: bool = True
    issues: List[str] = field(default_factory=list)


@dataclass(slots=True)
class LicenseInfo:
    status: str
    expires_on: datetime
    license_id: str


@dataclass(slots=True)
class UpdateStatus:
    last_success: Optional[datetime]
    last_result: str


@dataclass(slots=True)
class ScanInfo:
    scan_type: str
    started_at: datetime
    infected_objects: int
    cleaned_objects: int
    status: str


@dataclass(slots=True)
class ThreatEvent:
    detected_at: datetime
    name: str
    severity: str
    action: str


@dataclass(slots=True)
class EndpointSnapshot:
    metadata: UserMetadata
    protection_status: ProtectionStatus
    license_info: LicenseInfo
    update_status: UpdateStatus
    last_scan: ScanInfo
    threats: List[ThreatEvent] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    reachable: bool = True


@dataclass(slots=True)
class ComplianceRecord:
    user: UserMetadata
    final_status: str
    issue_summary: str
    threat_summary: str
    last_update: str
    last_scan: str
