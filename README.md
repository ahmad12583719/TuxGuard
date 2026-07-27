# 🛡️ TuxGuard

TuxGuard is a modular Host Intrusion Detection System (HIDS) built for Ubuntu Linux. It is designed as the foundation for a future SOC (Security Operations Center) platform focused on Linux security monitoring.

> **Current Status:** Active Development (Verification Phase)

---

## Overview

TuxGuard continuously monitors the Ubuntu operating system for suspicious activity and security events. It collects data from multiple system components, processes them through a rule engine, stores events in SQLite, exports logs to CSV, and presents alerts through a CLI/TUI interface.

The project is designed with modularity in mind, allowing additional monitoring plugins and security capabilities to be added in future releases.

---

## Current Features

- Log Monitoring
- Process Monitoring
- Network Monitoring
- File Integrity Monitoring (FIM)
- USB Device Monitoring
- Rule Engine
- Alert Manager
- SQLite Event Storage
- CSV Export
- Automatic Log Cleanup
- CLI Interface
- TUI Interface
- YAML Configuration
- Plugin-ready Architecture
- systemd Service Support

---

## Project Structure

```
TuxGuard/
├── data/
│   └── ids.db
├── exports/
├── ids/
│   ├── monitors/
│   │   ├── __init__.py
│   │   ├── fim.py
│   │   ├── logs.py
│   │   ├── network.py
│   │   ├── process.py
│   │   └── usb.py
│   ├── utils/
│   │   ├── __init__.py
│   │   └── maintenance.py
│   ├── __init__.py
│   └── main.py
├── venv/
├── README.md
├── PROJECT_STATUS.md
├── CHANGELOG.md
├── ROADMAP.md
├── LICENSE
└── pyproject.toml
└── ...
```

---

## Installation

```bash
git clone <repository-url>
cd TuxGuard

python3 -m venv venv
source venv/bin/activate

pip install -e .
```

---

## Running

```bash
tuxguard start
```

or

```bash
sudo systemctl start tuxguard
```

---

## Current Development Stage

The implementation phase is complete.

The project is currently undergoing:

- Functional Verification
- Security Hardening
- Performance Testing
- Stability Testing
- Documentation Improvements

---

## Planned Features

- MITRE ATT&CK Mapping
- YARA Integration
- Sigma Rules
- Threat Intelligence Feeds
- Email/Webhook Alerts
- Multi-host Monitoring
- Centralized SOC Server
- REST API
- Web Dashboard



