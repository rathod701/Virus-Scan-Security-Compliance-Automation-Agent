"""Business logic for interpreting endpoint telemetry into compliance labels."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable, List

from .models import ComplianceRecord, EndpointSnapshot


def _format_dt(value: datetime | None) -> str:
    if value is None:
        return "N/A"
    if value.tzinfo is None:
        return value.strftime("%Y-%m-%d %H:%M")
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


class ComplianceAnalyzer:
    """Scores endpoints following the reporting rules supplied by the user."""

    def build_records(self, snapshots: Iterable[EndpointSnapshot]) -> List[ComplianceRecord]:
        records: List[ComplianceRecord] = []
        for snapshot in snapshots:
            records.append(self._build_record(snapshot))
        return records

    def _build_record(self, snapshot: EndpointSnapshot) -> ComplianceRecord:
        if not snapshot.reachable:
            return ComplianceRecord(
                user=snapshot.metadata,
                final_status="UNKNOWN",
                issue_summary="Endpoint unreachable",
                threat_summary="N/A",
                last_update="N/A",
                last_scan="N/A",
            )

        issues: List[str] = []
        ps = snapshot.protection_status
        if not ps.realtime_enabled:
            issues.append("Real-time protection disabled")
        if not ps.modules_up_to_date:
            issues.append("Modules outdated")
        if ps.needs_restart:
            issues.append("Restart required")
        if not ps.activated:
            issues.append("Product not activated")
        issues.extend(ps.issues)
        issues.extend(snapshot.warnings)

        threat_summary = "None"
        if snapshot.threats:
            threat_summary = "; ".join(
                f"{t.detected_at.strftime('%m-%d %H:%M')} {t.name} ({t.action})" for t in snapshot.threats
            )

        if not ps.realtime_enabled or snapshot.threats:
            final_status = "CRITICAL"
        elif issues:
            final_status = "NOT_PROTECTED"
        else:
            final_status = "PROTECTED"

        issue_summary = "; ".join(issues) if issues else "None"

        last_scan = (
            f"{snapshot.last_scan.scan_type} {snapshot.last_scan.started_at.strftime('%Y-%m-%d %H:%M')}"
            f" ({snapshot.last_scan.infected_objects}/{snapshot.last_scan.cleaned_objects})"
        )

        return ComplianceRecord(
            user=snapshot.metadata,
            final_status=final_status,
            issue_summary=issue_summary,
            threat_summary=threat_summary,
            last_update=_format_dt(snapshot.update_status.last_success),
            last_scan=last_scan,
        )
