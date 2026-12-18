import pandas as pd
import subprocess
import re
import ipaddress
from collections import Counter

def get_system_logs():
    command = ["journalctl", "-u", "ssh", "-n", "100", "--no-pager"]
    result = subprocess.run(command, capture_output=True, text=True)
    return result.stdout 

logs = get_system_logs()
print(logs)

logs_lines = logs.splitlines()
auth_logs = []
for line in logs_lines:
    if "pam_unix" in line:
        auth_logs.append(line)
print("\n--- Authentication Logs ---")
for log in auth_logs:
    print(log)

failed_attempts = []
suspicious_ips = []

for line in logs_lines:
    log = line.lower()

    if "Failed password" in log or "authentication failure" in log:
        failed_attempts.append(log)

for attempt in failed_attempts:
    words = attempt.split()

    for word in words:
        try:
            ip = ipaddress.ip_address(word)
            suspicious_ips.append(str(ip))
        except ValueError:
            continue
        
print("\n--- Extracted IP Addresses ---")

for ip in suspicious_ips:
    print(ip)

ip_counts = Counter(suspicious_ips)
sorted_ips = ip_counts.most_common()
threshold = 5
suspicious_count = 0

for ip, count in sorted_ips:
    if count >= threshold:
        suspicious_count += 1

print("\n--- Failed Attempt Counts Per IP ---")

for ip, count in sorted_ips:
    if count >= threshold:
        print(f"WARNING: {ip} has {count} failed attempts!")
    else:
        print(f"IP Address: {ip} | Failed Attempts: {count}")

total_failed_attempts = len(failed_attempts)
print(f"Total failed attempts: {total_failed_attempts}")
print(f"Suspicious IPs: {suspicious_ips}")

with open("reports/security_report.txt", "w") as reports:
    reports.write("LOGIN ATTEMPT REPORT\n")
    reports.write("========================================\n")
