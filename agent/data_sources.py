"""Simulated telemetry collection for the prototype agent."""
from __future__ import annotations

import random
import time
from datetime import datetime, timezone

from .models import EndpointSnapshot, ProtectionStatus, ScanInfo, UpdateStatus, UserMetadata
from .sample_data import ENDPOINT_TELEMETRY, LICENSE


class ESETClient:
    """Very small shim that imitates ``ermm.exe`` calls for demos."""

    def __init__(self, simulate_latency: bool = True) -> None:
        self.simulate_latency = simulate_latency
        self._license = LICENSE

    def collect_snapshot(self, metadata: UserMetadata) -> EndpointSnapshot:
        payload = ENDPOINT_TELEMETRY.get(metadata.hostname)
        if self.simulate_latency:
            time.sleep(random.uniform(0.05, 0.15))

        if payload is None:
            now = datetime.now(timezone.utc)
            dummy_update = UpdateStatus(last_success=None, last_result="No data")
            dummy_scan = ScanInfo("Unknown", now, 0, 0, "No data")
            return EndpointSnapshot(
                metadata=metadata,
                protection_status=ProtectionStatus(
                    message="No response",
                    realtime_enabled=False,
                    modules_up_to_date=False,
                    activated=False,
                    issues=["No telemetry"],
                ),
                license_info=LICENSE,
                update_status=dummy_update,
                last_scan=dummy_scan,
                threats=[],
                warnings=["Host unreachable"],
                reachable=False,
            )

        return EndpointSnapshot(
            metadata=metadata,
            protection_status=payload["protection"],
            license_info=self._license,
            update_status=payload["update"],
            last_scan=payload["scan"],
            threats=payload["threats"],
            warnings=payload["warnings"],
        )
