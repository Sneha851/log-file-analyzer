import re
import os
import logging
from collections import Counter
from datetime import datetime
import pandas as pd

LOG_FILE = "logs/server.log"
OUTPUT_DIR = "output"

logging.basicConfig(
    filename="logs/analyzer.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

pattern = re.compile(
    r'(?P<time>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+'
    r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+'
    r'(?P<method>GET|POST|PUT|DELETE)\s+'
    r'(?P<code>\d{3})'
)

def severity(code):
    code = int(code)
    if 400 <= code <= 499:
        return "Warning"
    elif 500 <= code <= 599:
        return "Critical"
    return "Info"

def analyze_logs(file_path):
    total_requests = 0
    total_errors = 0
    corrupted = 0

    error_counter = Counter()
    ip_errors = Counter()
    severity_counter = Counter()
    hourly_errors = Counter()

    with open(file_path, "r") as f:
        for line in f:
            total_requests += 1
            match = pattern.search(line)

            if not match:
                corrupted += 1
                continue

            code = int(match.group("code"))
            ip = match.group("ip")
            time = match.group("time")

            if 400 <= code <= 599:
                total_errors += 1
                error_counter[code] += 1
                ip_errors[ip] += 1
                severity_counter[severity(code)] += 1

                dt = datetime.strptime(time, "%Y-%m-%d %H:%M:%S.%f")
                hourly_errors[dt.hour] += 1

    # ------------- UNIQUE FEATURES -------------
    # 1) Anomaly detection
    anomalies = []
    avg_errors = sum(hourly_errors.values()) / 24
    for hr, count in hourly_errors.items():
        if count > avg_errors * 3:
            anomalies.append((hr, count))

    # 2) IP blacklist recommendation
    blacklist = [ip for ip, c in ip_errors.items() if c > 200]

    # 3) Alert simulation
    alert = None
    if severity_counter["Critical"] > 100:
        alert = "ALERT: Critical errors exceeded threshold!"

    return {
        "total_requests": total_requests,
        "total_errors": total_errors,
        "corrupted": corrupted,
        "error_counter": error_counter,
        "ip_errors": ip_errors,
        "severity_counter": severity_counter,
        "hourly_errors": hourly_errors,
        "anomalies": anomalies,
        "blacklist": blacklist,
        "alert": alert
    }

def save_report(data):
    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR)

    with open(f"{OUTPUT_DIR}/summary_report.txt", "w") as f:
        f.write("LOG ANALYSIS REPORT\n")
        f.write("-------------------\n")
        f.write(f"Total Requests: {data['total_requests']}\n")
        f.write(f"Total Errors: {data['total_errors']}\n")
        f.write(f"Corrupted Logs: {data['corrupted']}\n\n")

        f.write("Error Frequency:\n")
        for code, count in data["error_counter"].items():
            f.write(f"{code}: {count}\n")

        f.write("\nSeverity Frequency:\n")
        for sev, count in data["severity_counter"].items():
            f.write(f"{sev}: {count}\n")

        f.write("\nTop 5 IPs generating errors:\n")
        for ip, count in data["ip_errors"].most_common(5):
            f.write(f"{ip}: {count}\n")

        f.write("\nHourly Error Trend:\n")
        for hour, count in sorted(data["hourly_errors"].items()):
            f.write(f"{hour}:00 - {count}\n")

        f.write("\nAnomalies (High error hours):\n")
        for hr, cnt in data["anomalies"]:
            f.write(f"{hr}:00 - {cnt}\n")

        f.write("\nIP Blacklist Recommendation:\n")
        for ip in data["blacklist"]:
            f.write(f"{ip}\n")

        if data["alert"]:
            f.write("\nALERT:\n")
            f.write(data["alert"] + "\n")

    logging.info("Report saved to output/summary_report.txt")

def main():
    logging.info("Log analysis started")
    data = analyze_logs(LOG_FILE)
    save_report(data)
    logging.info("Log analysis completed")

if __name__ == "__main__":
    main()
