#!/usr/bin/env python3

import subprocess
import re
import signal
import sys
import time
from datetime import datetime

RUNNING = True


def get_time():
    return datetime.now().strftime("%H:%M:%S")


def print_alert(severity, threat_type, msg):
    """Print alert."""
    print(f"\n[{severity}] {threat_type}")
    print(f"  {get_time()} - {msg}")


def check_sensitive_files():
    """Check for access to sensitive files using lsof."""
    sensitive = ["/etc/shadow", "/etc/sudoers", "/root/.ssh"]
    try:
        result = subprocess.run(
            ["lsof"] + sensitive,
            capture_output=True, text=True, timeout=5
        )
        if result.stdout:
            for line in result.stdout.strip().split("\n")[1:]:  # Skip header
                if line:
                    parts = line.split()
                    if len(parts) >= 9:
                        proc = parts[0]
                        user = parts[1]
                        file = parts[8]
                        print_alert("CRITICAL", "SENSITIVE_FILE_ACCESS",
                                   f"{proc} (user: {user}) accessing {file}")
    except:
        pass


def is_private_ip(ip):
    """Check if IP is private/local."""
    if ip.startswith(("127.", "10.", "192.168.")):
        return True
    # Check 172.16.0.0 - 172.31.255.255
    if ip.startswith("172."):
        second_octet = int(ip.split(".")[1])
        if 16 <= second_octet <= 31:
            return True
    return False


def check_network_connections():
    """Check for external network connections using ss."""
    try:
        result = subprocess.run(
            ["ss", "-tunp"],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.strip().split("\n")[1:]:  # Skip header
            if "ESTAB" in line:
                parts = line.split()
                if len(parts) >= 5:
                    remote = parts[4]
                    if ":" in remote:
                        ip, port = remote.rsplit(":", 1)
                        if not is_private_ip(ip):
                            proc = parts[6] if len(parts) > 6 else "unknown"
                            print_alert("CRITICAL", "EXTERNAL_NETWORK_CONNECTION",
                                       f"Connection to {ip}:{port} - {proc}")
    except:
        pass


def check_log_tampering():
    """Check for log tampering using process monitoring."""
    tamper_commands = ["rm /var/log", "truncate /var/log", 
                       "echo.*> /var/log", "cat /dev/null > /var/log",
                       "systemctl stop rsyslog", "systemctl stop syslog",
                       "systemctl stop auditd", "history -c"]
    try:
        result = subprocess.run(
            ["ps", "aux"],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.strip().split("\n")[1:]:  # Skip header
            for cmd in tamper_commands:
                if re.search(cmd, line, re.IGNORECASE):
                    parts = line.split()
                    user = parts[0]
                    pid = parts[1]
                    command = " ".join(parts[10:])
                    print_alert("CRITICAL", "LOG_TAMPERING",
                               f"User {user} (PID: {pid}) - {command[:60]}")
                    break
    except:
        pass


def check_time_changes():
    """Check for recent time changes using journalctl."""
    try:
        result = subprocess.run(
            ["journalctl", "-b", "-g", "time", "--no-pager", "-n", "50"],
            capture_output=True, text=True, timeout=5
        )
        patterns = [
            r"date.*-s",
            r"timedatectl.*set-time",
            r"time.*step",
            r"clock.*set",
            r"systemd-timesyncd.*step",
        ]
        for line in result.stdout.strip().split("\n"):
            for pattern in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    timestamp = line.split()[1] if len(line.split()) > 1 else get_time()
                    print_alert("HIGH", "SYSTEM_TIME_CHANGE",
                               f"{line[:100]}")
                    break
    except:
        pass


def signal_handler(sig, frame):
    global RUNNING
    RUNNING = False
    print("\n\nStopping monitor...")
    sys.exit(0)


def main():
    global RUNNING

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    print("=" * 60)
    print("SYSTEM THREAT MONITOR - Runtime")
    print("=" * 60)
    print(f"Started: {get_time()}")
    print("\nMonitoring 4 threat categories:")
    print("  1. Sensitive file access")
    print("  2. External network connections")
    print("  3. Log file tampering")
    print("  4. System time changes")
    print("\nPress Ctrl+C to stop\n")
    print("-" * 60)
    print("Scanning... (checks every 2 seconds)\n")

    iteration = 0
    while RUNNING:
        iteration += 1
        print(f"\n[{get_time()}] Scan #{iteration}")

        check_sensitive_files()
        check_network_connections()
        check_log_tampering()
        check_time_changes()

        time.sleep(2)


if __name__ == "__main__":
    main()
