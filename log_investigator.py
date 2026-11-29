import json  # Writes the finished investigation report as JSON.
from collections import Counter  # Counts repeated IP addresses, ports, and users.
from datetime import datetime  # Checks timestamps and prints the report time.
from pathlib import Path  # Builds file paths relative to this script.

BASE_DIR = Path(__file__).resolve().parent


def load_suspicious_ips(filepath):  # Reads the IPs that should be checked in the logs.
    with open(filepath, "r", encoding="utf-8") as file:
        ips = set()
        for line in file:
            ip = line.strip()
            if ip and not ip.startswith("#"):
                ips.add(ip)
        return ips


def load_data(filepath, log_type):  # Reads and checks one firewall or authentication log.
    records = []
    malformed_count = 0
    required_fields = {"src", "dst", "proto", "port", "bytes"} if log_type == "firewall" else {"user", "src", "host", "method"}
    valid_events = {"BLOCKED", "ALLOWED"} if log_type == "firewall" else {"LOGIN_SUCCESS", "LOGIN_FAILED"}
    expected_parts = 8 if log_type == "firewall" else 7

    if log_type not in {"firewall", "auth"}:
        raise ValueError("log_type must be 'firewall' or 'auth'")

    with open(filepath, "r", encoding="utf-8") as file:
        for line in file:
            parts = line.split()
            if not parts:
                continue
            if len(parts) != expected_parts:
                malformed_count += 1
                continue

            try:
                timestamp = datetime.strptime(parts[0] + " " + parts[1], "%Y-%m-%d %H:%M:%S")
                fields = dict(part.split("=", 1) for part in parts[3:])
                if parts[2] not in valid_events or not required_fields.issubset(fields):
                    raise ValueError("missing or invalid log fields")

                if log_type == "firewall":
                    record = {"timestamp": timestamp, "action": parts[2], "src_ip": fields["src"], "dst_ip": fields["dst"], "proto": fields["proto"], "port": int(fields["port"]), "bytes": int(fields["bytes"])}
                else:
                    record = {"timestamp": timestamp, "event": parts[2], "user": fields["user"], "src_ip": fields["src"], "host": fields["host"], "method": fields["method"]}

                records.append(record)
            except (ValueError, KeyError):
                malformed_count += 1

    return records, malformed_count


def analyse_data(firewall_records, auth_records):  # Summarizes the valid events.
    failed_logins = [record for record in auth_records if record["event"] == "LOGIN_FAILED"]
    results = {
        "firewall_total": len(firewall_records),
        "auth_total": len(auth_records),
        "firewall_allowed": sum(record["action"] == "ALLOWED" for record in firewall_records),
        "firewall_blocked": sum(record["action"] == "BLOCKED" for record in firewall_records),
        "login_success": sum(record["event"] == "LOGIN_SUCCESS" for record in auth_records),
        "login_failed": len(failed_logins),
        "top_firewall_src_ips": [{"ip": ip, "count": count} for ip, count in Counter(record["src_ip"] for record in firewall_records).most_common(10)],
        "top_auth_src_ips": [{"ip": ip, "count": count} for ip, count in Counter(record["src_ip"] for record in auth_records).most_common(10)],
        "top_ports": [{"port": port, "count": count} for port, count in Counter(record["port"] for record in firewall_records).most_common(10)],
        "targeted_accounts": [{"user": user, "failed_attempts": count} for user, count in Counter(record["user"] for record in failed_logins).most_common(10)],
        "firewall_records": firewall_records,
        "auth_records": auth_records,
    }
    return results


def calculate_risks(results, suspicious_ips):  # Checks known suspicious IPs against both logs.
    findings = []
    for ip in suspicious_ips:
        firewall_hits = sum(record["src_ip"] == ip for record in results["firewall_records"])
        auth_hits = sum(record["src_ip"] == ip for record in results["auth_records"])
        total_hits = firewall_hits + auth_hits
        if total_hits == 0:
            continue
        risk = "HIGH" if total_hits > 10 else "MEDIUM" if total_hits > 3 else "LOW"
        findings.append({"ip": ip, "risk_level": risk, "firewall_hits": firewall_hits, "auth_hits": auth_hits, "total_hits": total_hits})

    priority = {"HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda finding: priority[finding["risk_level"]])
    results["risks_findings"] = findings
    return results


def generate_report(results, output_file):  # Prints a short summary and writes the JSON report.
    generated_at = datetime.now().astimezone().strftime("%d/%m/%y %H:%M")
    print("=== SECURITY INVESTIGATION REPORT (" + generated_at + ") ===")
    print("Valid Firewall Events:", results["firewall_total"])
    print("Valid Auth Events:", results["auth_total"])
    report = {"generated_at": generated_at}
    report.update({key: value for key, value in results.items() if key not in {"firewall_records", "auth_records"}})
    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("[INFO] Report successfully saved to", output_file)


def main():  # Runs the full investigation from start to finish.
    suspicious_ips = load_suspicious_ips(BASE_DIR / "suspicious_ips.txt")
    firewall_records, firewall_bad = load_data(BASE_DIR / "firewall.log", "firewall")
    auth_records, auth_bad = load_data(BASE_DIR / "authentication.log", "auth")
    results = analyse_data(firewall_records, auth_records)
    results["malformed_lines"] = {"firewall": firewall_bad, "auth": auth_bad}
    results = calculate_risks(results, suspicious_ips)
    generate_report(results, BASE_DIR / "investigation_report.json")


if __name__ == "__main__":
    main()
