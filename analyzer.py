from collections import defaultdict

log_file = "sample_log.txt"

ip_attempts = defaultdict(int)
user_attempts = defaultdict(int)

total_fail = 0
total_success = 0

with open(log_file, "r") as file:
    for line in file:
        parts = line.split("|")

        ip = parts[0].split(":")[1].strip()
        user = parts[1].split(":")[1].strip()
        status = parts[2].split(":")[1].strip()

        if status == "FAIL":
            ip_attempts[ip] += 1
            user_attempts[user] += 1
            total_fail += 1
        else:
            total_success += 1

# Şüpheli IP ve kullanıcılar
suspicious_ips = {ip: count for ip, count in ip_attempts.items() if count >= 3}
suspicious_users = {user: count for user, count in user_attempts.items() if count >= 3}

# Rapor oluştur
with open("report.txt", "w") as report:
    report.write("=== SECURITY ANALYSIS REPORT ===\n\n")

    report.write(f"Total Failed Attempts: {total_fail}\n")
    report.write(f"Total Successful Logins: {total_success}\n\n")

    report.write("Suspicious IPs:\n")
    for ip, count in suspicious_ips.items():
        report.write(f"{ip} -> {count} failed attempts\n")

    report.write("\nSuspicious Users:\n")
    for user, count in suspicious_users.items():
        report.write(f"{user} -> {count} failed attempts\n")

print("Analysis complete. Check report.txt")