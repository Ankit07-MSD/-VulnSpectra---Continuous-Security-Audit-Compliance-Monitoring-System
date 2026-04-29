# VulnSpectra

VulnSpectra is a Continuous Security Audit and Compliance Monitoring System (CSACMS) built with Flask, SQLite, Nmap, Lynis, ReportLab, and Schedule.

## Features

- Network port and service scanning with Nmap
- System audit parsing with Lynis
- Vulnerability severity analysis
- Compliance checks for ISO 27001, CIS, and OWASP-aligned controls
- Risk scoring and risk classification
- Scan history storage in SQLite
- Interactive dashboard with Chart.js and Bootstrap
- PDF report generation
- SMTP alert support
- Background scheduler for recurring scans

## Setup

1. Install dependencies with `pip install -r requirements.txt`
2. Install Nmap on Windows
3. Install Lynis inside WSL Ubuntu
4. Run `python run.py`

The dashboard is available at `http://127.0.0.1:5000`.

## Windows + WSL Lynis

If you are on Windows, the application automatically tries to run Lynis through WSL using:

`wsl -d Ubuntu -u root lynis audit system --quick`

If your distro name is different, set the environment variable before starting the app:

```powershell
$env:VULNSPECTRA_WSL_DISTRO="Ubuntu"
python run.py
```
