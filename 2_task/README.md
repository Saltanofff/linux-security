## System Threat Monitor

### Events Detected

| # | Event | Description |
|---|-------|-------------|
| 1 | **Sensitive File Access** | Processes accessing `/etc/shadow`, `/etc/sudoers`, or `/root/.ssh` |
| 2 | **External Network Connections** | Any outbound connection to non-private IP addresses (potential reverse shells, tunnels, C2) |
| 3 | **Log File Tampering** | Commands attempting to delete, truncate, or stop logging services |
| 4 | **System Time Changes** | Manual time modifications via `date`, `timedatectl`, or NTP step adjustments |

### Why These Events Matter

#### 1. Sensitive File Access
- `/etc/shadow` contains password hashes - access enables offline cracking
- `/etc/sudoers` controls privilege escalation - modification grants root access
- `/root/.ssh` contains SSH keys - access allows unauthorized remote login

#### 2. External Network Connections
- Indicates **data exfiltration** or **command-and-control (C2)** communication
- Reverse shells give attackers interactive system access
- Tunnels can bypass firewalls and hide malicious traffic

#### 3. Log File Tampering
- **Critical indicator of compromise** - attackers cover their tracks
- Prevents forensic analysis and incident response
- Often happens after initial access to hide ongoing activity

#### 4. System Time Changes
- **Log evasion** - makes log correlation and timeline reconstruction difficult
- Can bypass SSL/TLS certificate validity checks
- May indicate sophisticated attacker trying to hide activity

### Usage

#### Simple test
```bash
# Start monitor in background
sudo python3 system_threat_monitor.py > /tmp/threats.txt 2>&1 &
sleep 2
# Trigger 1: Sensitive file access
sudo cat /etc/shadow > /dev/null &
# Trigger 2: External connection (reverse shell simulation)
nc -w1 185.234.72.15 4444 &
# Trigger 3: Log tampering command
sudo rm /var/log/test.log 2>/dev/null &
sleep 8
# View all detected threats
cat /tmp/threats.txt

# Cleanup
pkill -f system_threat_monitor.py
```
#### How It Works

The script runs in a loop, scanning every 2 seconds:

| Check | Method | What It Monitors |
|-------|--------|------------------|
| Sensitive files | `lsof` | Open file handles on critical files |
| Network connections | `ss -tunp` | Established TCP/UDP connections |
| Log tampering | `ps aux` | Running processes with suspicious commands |
| Time changes | `journalctl` | System log entries about time modifications |

#### Notes

- **Runtime monitoring only** - detects active threats, not historical events
- **No auditd dependency** - uses standard system tools
