# TimeFusion: Digital Forensics

TimeFusion is a modular digital forensics framework that ingests artefacts, detects timestamp anomalies, and fuses evidence into confidence-scored time windows for probabilistic timeline reconstruction.

This repository contains:
- **Ingestion module** (Python package, CLI) for parsing artefacts and producing normalized JSON/CSV. 
- **Backend API** (FastAPI + SQLite) for storing & querying events, anomalies, and fusion windows.
- **Detection module** for rule-based anomaly detection.
- **Fusion module** for combining multi-source artefacts into a unified, confidence-scored timeline.
- **Analytics module** for computing timeline integrity scores and forensic reliability metrics.
- **Reporting engine** for generating case-ready CSV, JSON, and PDF reports.
- **Dashboard** which integrates and connects everything together, serving as the interface to be used.

## Architecture
1. **Ingestion** parses `$MFT`, EVTX, USN, Prefetch, and browser history into a unified event schema (JSON/CSV).
2. **Conflict Detection** tags anomalies (e.g., `$SI` vs `$FN` mismatches, clock rollback, gaps).
3. **Fusion** aggregates evidence into confidence-scored time windows.
4. **Analytics** computes various metrics based on the results derived from **Conflict Detection** and **Fusion**.
5. **Reports** are churned out to display and visualise the overall case.
6. **Backend** provides a storage/query layer for events, anomalies, and fused windows over REST.

## Installation

Python 3.10+ is recommended. On Windows, create a virtual environment and install dependencies.

To run TimeFusion (server + UI dashboard):

1. Ensure you have Python 3.10+
2. Run:
```
    python run_timefusion.py
```
The launcher will:
- Create `.venv` if missing
- Install all dependencies
- Start the backend on http://127.0.0.1:8001
- Open the dashboard automatically

## License

This project is for educational and forensic research purposes.
