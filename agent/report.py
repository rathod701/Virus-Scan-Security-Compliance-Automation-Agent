"""Reporting helpers: textual summary plus table screenshot generation."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence

import matplotlib.pyplot as plt

from .models import ComplianceRecord


class ReportBuilder:
    def __init__(self, output_dir: str | Path = "artifacts") -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def build_summary(self, records: Iterable[ComplianceRecord]) -> str:
        counts = Counter(r.final_status for r in records)
        ordered = [
            f"{status}: {counts.get(status, 0)}" for status in ("PROTECTED", "NOT_PROTECTED", "CRITICAL", "UNKNOWN")
        ]
        return ", ".join(ordered)

    def build_table_image(
        self,
        records: Sequence[ComplianceRecord],
        filename: str | None = None,
    ) -> Path:
        headers = [
            "User",
            "Designation",
            "PC",
            "Status",
            "Issues",
            "Threats",
            "Last Update",
            "Last Scan",
        ]
        cell_data = [
            [
                r.user.name,
                r.user.designation,
                r.user.pc_name,
                r.final_status,
                r.issue_summary,
                r.threat_summary,
                r.last_update,
                r.last_scan,
            ]
            for r in records
        ]

        fig_height = max(2.0, 0.6 * len(cell_data) + 1.5)
        fig, ax = plt.subplots(figsize=(14, fig_height))
        ax.axis("off")

        table = ax.table(cellText=cell_data, colLabels=headers, loc="center")
        table.auto_set_font_size(False)
        table.set_fontsize(8)
        table.scale(1, 1.3)

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        output_name = filename or f"compliance_{timestamp}.png"
        output_path = self.output_dir / output_name
        fig.tight_layout()
        fig.savefig(output_path, dpi=200)
        plt.close(fig)
        return output_path
