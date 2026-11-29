COMP H2702 – Scripting for Cybersecurity

Log Investiogator

A Python script that reads both firewalla and authentication log files, checks them against the suspicious IP watchlist, count malformed entries , and exports a structured Investiogaton reprot

#Project file

log_investigation.py - Main Python script. Uses Python 3 standard libraries: 'pathlib', 'json','collections', and 'datetime'.
suspicious_ip.txt - Watchlist of known suspicious IP adresses (supports blank line and comments)
firewall.log - Firewall log file containing connection events.
authentication.log - authentication log file cotnaining login events
investigation_report.json - Gernerated output report created when the script runs 

##How to Run

1. Open a terminal in the project folder containing `log_investigator.py` and the input files.
2. Run the script with Python 3:

```bash
python log_investigator.py
