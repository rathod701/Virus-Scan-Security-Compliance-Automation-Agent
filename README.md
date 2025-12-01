# Security Compliance Automation Agent

Prototype implementation of the AvenDATA **Security Compliance Automation Agent**.
It simulates `ermm.exe` calls for seven representative endpoints, interprets
ESET telemetry into compliance labels, and renders a visual report that can later
be attached to Jira. Jira-specific automation is intentionally out of scope for
this iteration per the user request.

## What’s included
- HR/AD-style roster for seven endpoints with names, designations, and hostnames.
- Simulated `ermm.exe` results covering protection status, updates, scans,
  license info, warnings, and threat logs.
- Rule engine that maps telemetry into `PROTECTED`, `NOT_PROTECTED`,
  `CRITICAL`, or `UNKNOWN`.
- Report builder that prints a console summary and renders a PNG table via
  Matplotlib (`artifacts/compliance_<timestamp>.png`).

## Running the prototype
```bash
cd /workspace
python3 -m pip install -r requirements.txt
python3 main.py
```

The script prints a status breakdown and lists each user with their issues and
threats. The PNG artifact shows the same information in a compact visual table.

## Code map
- `agent/models.py` – dataclasses describing users, telemetry, and summary rows.
- `agent/sample_data.py` – dummy HR roster plus simulated ESET outputs.
- `agent/data_sources.py` – lightweight client that mimics `ermm.exe` calls.
- `agent/analyzer.py` – business rules for producing compliance records.
- `agent/report.py` – console summary + Matplotlib table renderer.
- `main.py` – orchestration entrypoint covering end-to-end flow.

## Next steps
- Swap the simulated client with real remote execution that shells out to
  `ermm.exe get …` via RMM/PowerShell.
- Wire up Jira subtask discovery plus attachment upload calls.
- Extend the roster source to query HR/AD systems instead of using inline data.
