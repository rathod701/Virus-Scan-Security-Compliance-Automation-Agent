from __future__ import annotations

from pathlib import Path

from agent.analyzer import ComplianceAnalyzer
from agent.data_sources import ESETClient
from agent.report import ReportBuilder
from agent.sample_data import SAMPLE_USERS


def run() -> None:
    client = ESETClient(simulate_latency=False)
    analyzer = ComplianceAnalyzer()
    reporter = ReportBuilder(output_dir=Path("artifacts"))

    snapshots = [client.collect_snapshot(user) for user in SAMPLE_USERS]
    records = analyzer.build_records(snapshots)

    summary = reporter.build_summary(records)
    image_path = reporter.build_table_image(records)

    print("ESET daily compliance run complete")
    print(summary)
    print(f"Report image saved to: {image_path}")
    print("Detailed table:")
    for record in records:
        print(
            f"- {record.user.name} ({record.user.pc_name}): {record.final_status} | "
            f"Issues: {record.issue_summary} | Threats: {record.threat_summary}"
        )


if __name__ == "__main__":
    run()
