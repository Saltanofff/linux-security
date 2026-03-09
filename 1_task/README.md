### Attack vectors and counter-measures

Most common attack vectors on public facing linux server:

| Attack Vector               | Description                                       |
| --------------------------- | ------------------------------------------------- |
| SSH brute force             | Automated bots attempting password logins         |
| Service exploitation        | Vulnerabilities in exposed services               |
| Unnecessary services        | Running services expand attack surface            |
| Kernel exploitation         | Privilege escalation via kernel weaknesses        |
| Unpatched software          | Known CVEs exploited remotely                     |
| Misconfigured network stack | Network-based attacks (spoofing, redirects, etc.) |

To protected against possble threats above, following **defense-in-depth** measures have been developed: 
```sh
Internet
   │
   ▼
Deception and Firewalling 
   │-- SSH port usage
   |-- UFW rules
   ▼  
Updated and Hardened Services
   |-- System Latest Updates
   |-- SSH Hardening
   |-- Minimal Services
   │
   ▼
Intrusion Prevention
   |-- Fail2Ban
   │
   ▼
Kernel Security
   |-- sysctl hardening
   │
   ▼
Process Isolation
   |-- AppArmor
```
### Summary solution table 

| Attack Vector               | Security Control         | Ansible Role              | Tags for Execution                       | Threat Mitigation                            |
| --------------------------- | ------------------------ | ------------------------- | -----------------------------------------| ---------------------------------------------|
| SSH brute force             | SSH hardening            | `ssh_hardening`           | `--tags ssh`                             | Key-only auth, root login disabled           |
| SSH brute force             | Intrusion prevention     | `intrusion_prevention`    | `--tags intrusion_prevention, fail2ban`  | IP banning after failed attempts             |
| Service exploitation        | Firewall                 | `firewall`                | `--tags firewall`                        | Default-deny policy, explicit allow rules    |
| Unnecessary services        | Service minimization     | `base`                    | `--tags base, services`                  | Reduced attack surface                       |
| Kernel exploitation         | Kernel hardening         | `kernel_hardening`        | `--tags kernel_hardening, sysctl`        | Secure kernel parameters                     |
| Unpatched software          | Auto updates             | `base`                    | `--tags base, updates`                   | Automatic security patches                   |
| Misconfigured network stack | Kernel hardening         | `kernel_hardening`        | `--tags kernel_hardening, sysctl`        | Anti-spoofing, redirect protection           |
| Post-compromise             | Mandatory access control | `apparmor`                | `--tags apparmor`                        | Process confinement, privilege restriction   |


### Directory Structure
```
server-hardening/
├── hardening.yml              
├── inventory.yml              
├── group_vars/
│   └── all.yml              
└── roles/
    ├── base                   
    ├── firewall               
    ├── ssh_hardening         
    ├── intrusion_prevention   
    ├── kernel_hardening       
    └── apparmor              
```
---
### How to start

#### 1. Configure inventory
Edit `inventory.yml` with your server details:

```yaml
all:
  children:
    servers:
      hosts:
        server1:
          ansible_host: <server_ip>
      vars:
        ansible_user: <ansible_user>
        ansible_become: true
```
#### 2. Customize variables (optional) based on roles as follows:

#### 2.1. SSH hardening

 - Location
`roles/ssh_hardening/templates/sshd_config.j2`

 - Parameters

| Parameter | Value | Description | Drawbacks/Considerations |
|-----------|-------|-------------|--------------------------|
| `Protocol` | 2 | SSH Protocol version 2 only (v1 has known vulnerabilities) | None - Protocol 1 is obsolete |
| `Port` | 2222  | SSH listening port | Changing from 22 reduces ssh bots hit and log noise but is "security by obscurity" |
| `PermitRootLogin` | no | Prevents direct root login via SSH | Requires sudo access configuration; may inconvenience admins |
| `PasswordAuthentication` | no | Disables password-based authentication | **Critical**: Requires SSH keys configured before enabling |
| `PubkeyAuthentication` | yes | Enables public key authentication | None - recommended best practice |
| `PermitEmptyPasswords` | no | Prevents login with empty passwords | None - should always be disabled |
| `MaxAuthTries` | 3 | Maximum authentication attempts per connection | Too low may lock out users with multiple keys |
| `MaxStartups` | 10:30:60 | Max concurrent unauthenticated connections to protect against DoS attacks (start:rate:full) | Too restrictive may cause connection delays during attacks |
| `ClientAliveInterval` | 300 | Seconds before sending keepalive messages | Detects dead connections; may interfere with some firewalls |
| `ClientAliveCountMax` | 2 | Number of keepalives before disconnect | Low value may disconnect slow/unstable connections |
| `LoginGraceTime` | 60 | Time allowed to authenticate (seconds) | Too short may inconvenience slow typists or high-latency connections |
| `X11Forwarding` | no | Disables X11 graphical forwarding | Prevents running GUI apps remotely; reduces attack surface |
| `AllowTcpForwarding` | no | Disables SSH tunneling | Prevents using server as jump host; may break some workflows |
| `AllowAgentForwarding` | no | Disables SSH agent forwarding | Prevents key forwarding; more secure but less convenient |
| `PermitTunnel` | no | Disables layer 2/3 tunneling | Prevents VPN-like tunnels through SSH |
| `LogLevel` | VERBOSE | Enhanced logging for security auditing | Increased log volume; minimal performance impact |
| `StrictModes` | yes | Checks file permissions before accepting login | May cause issues if permissions are misconfigured |
| `UsePAM` | yes | Uses PAM for authentication | Required for most modern authentication methods |

#### Risks
- **Lockout risk**: Misconfiguration can prevent SSH access entirely
- **Key requirement**: Password auth disabled means lost keys = no access
- **Validation**: Template includes `validate: /usr/sbin/sshd -t -f %s` to prevent bad configs


#### 2.2. Firewall (UFW)

### Location
`roles/firewall/tasks/firewall.yml`

### Parameters

| Parameter | Value | Description | Drawbacks/Considerations |
|-----------|-------|-------------|--------------------------|
| `direction: incoming` | deny | Default policy for incoming connections | Blocks all incoming traffic not explicitly allowed |
| `direction: outgoing` | allow | Default policy for outgoing connections | Allows all outbound; could be restricted further |
| `allowed_ports` | 2222, 80, 443 | TCP ports explicitly allowed | Must be customized for your application needs |
| `state: enabled` | - | Activates the firewall | **Critical**: Ensure SSH port is allowed before enabling |

### Risks
- **Remote lockout**: Enabling firewall without SSH port allowed will disconnect session
- **Application breakage**: Applications on non-standard ports will be blocked
- **No rate limiting**: UFW doesn't provide connection rate limiting (Fail2Ban complements this)



## Fail2Ban

### Location
`roles/intrusion_prevention/tasks/fail2ban.yml`  
`roles/intrusion_prevention/templates/jail.local.j2`

### Parameters

| Parameter | Value | Description | Drawbacks/Considerations |
|-----------|-------|-------------|--------------------------|
| `bantime` | 3600 (1 hour) | Duration of IP ban in seconds | Too long may block legitimate users behind NAT |
| `findtime` | 600 (10 min) | Time window for counting failures | Shorter window = more aggressive detection |
| `maxretry` | 5 | Failures before ban | Too low may catch users with typos; too high reduces protection |
| `backend` | auto | Log file monitoring backend | 'auto' selects best available (systemd, polling, etc.) |
| `action` | %(action_mwl)s | Action on ban (ban + email with logs) | Email requires MTA configured; may spam on active attacks |
| `banaction` | ufw | Method to implement bans | Uses UFW; ensure UFW is enabled |
| `enabled` (sshd + sshd-ddos) | true | Activates SSH jail | Essential for SSH brute force/ddos protection |
| `port` (sshd) | {{ ssh_port }} | Monitored port | Must match SSH port configuration |

### Risks
- **False positives**: Legitimate users may be banned after password typos
- **NAT issues**: All users behind same IP get banned if one triggers it
- **Resource usage**: Minimal but present (log monitoring)
- **Bypass**: Determined attackers can rotate IPs; not a complete solution

---

## Kernel Hardening (sysctl)

### Location
`roles/kernel_hardening/tasks/sysctl.yml`  
`group_vars/all.yml` (sysctl_settings)

### Parameters

#### IP Forwarding
| Parameter | Value | Description | Drawbacks |
|-----------|-------|-------------|-----------|
| `net.ipv4.ip_forward` | 0 | Disables IPv4 packet forwarding | Breaks routing/NAT functionality if server is a router |
| `net.ipv6.conf.all.forwarding` | 0 | Disables IPv6 packet forwarding | None if IPv6 not used |

#### Source Routing
| Parameter | Value | Description | Drawbacks |
|-----------|-------|-------------|-----------|
| `net.ipv4.conf.all.accept_source_route` | 0 | Ignores source-routed packets | None - source routing is rarely legitimate |
| `net.ipv4.conf.default.accept_source_route` | 0 | Default for new interfaces | None |
| `net.ipv6.conf.all.accept_source_route` | 0 | IPv6 source route rejection | None |

#### ICMP Redirects
| Parameter | Value | Description | Drawbacks |
|-----------|-------|-------------|-----------|
| `net.ipv4.conf.all.accept_redirects` | 0 | Ignores ICMP redirects | May impact network optimization in trusted networks |
| `net.ipv4.conf.default.accept_redirects` | 0 | Default for new interfaces | None |
| `net.ipv6.conf.all.accept_redirects` | 0 | IPv6 redirect rejection | None |
| `net.ipv4.conf.all.secure_redirects` | 0 | No secure redirects either | None |
| `net.ipv4.conf.all.send_redirects` | 0 | Don't send redirects | None for non-router systems |

#### Reverse Path Filtering
| Parameter | Value | Description | Drawbacks |
|-----------|-------|-------------|-----------|
| `net.ipv4.conf.all.rp_filter` | 1 | Enables reverse path filtering | May drop packets in asymmetric routing scenarios |
| `net.ipv4.conf.default.rp_filter` | 1 | Default for new interfaces | None |

#### SYN Cookies (DoS Protection)
| Parameter | Value | Description | Drawbacks |
|-----------|-------|-------------|-----------|
| `net.ipv4.tcp_syncookies` | 1 | Protects against SYN flood attacks | Minimal; may slightly impact connection establishment |

#### ICMP Settings
| Parameter | Value | Description | Drawbacks |
|-----------|-------|-------------|-----------|
| `net.ipv4.icmp_echo_ignore_broadcasts` | 1 | Ignores broadcast pings | None - prevents Smurf attacks |
| `net.ipv4.icmp_ignore_bogus_error_responses` | 1 | Ignores invalid ICMP errors | None |

#### Logging
| Parameter | Value | Description | Drawbacks |
|-----------|-------|-------------|-----------|
| `net.ipv4.conf.all.log_martians` | 1 | Logs suspicious packets | Increases kernel log volume |
| `net.ipv4.conf.default.log_martians` | 1 | Default for new interfaces | None |

#### IPv6
| Parameter | Value | Description | Drawbacks |
|-----------|-------|-------------|-----------|
| `net.ipv6.conf.all.disable_ipv6` | 1 | Disables IPv6 | **Critical**: Breaks IPv6 connectivity if needed |
| `net.ipv6.conf.default.disable_ipv6` | 1 | Default for new interfaces | None if IPv6 disabled |
| `net.ipv6.conf.lo.disable_ipv6` | 1 | Disable on loopback | None |

### Risks
- **Network functionality**: Some settings may break legitimate networking
- **IPv6**: Disabled by default; enable if your infrastructure uses IPv6
- **Asymmetric routing**: rp_filter may drop valid packets in complex networks

---

## AppArmor

### Location
`roles/apparmor/tasks/apparmor.yml`

### Configuration

| Parameter | Value | Description | Drawbacks/Considerations |
|-----------|-------|-------------|--------------------------|
| `apparmor` package | installed | Installs AppArmor framework | Minimal disk space (~5MB) |
| `apparmor-utils` | installed | Management utilities | None |
| Service state | started | Enables AppArmor service | None |
| Profile enforcement | sshd, python3 | Enforces profiles for specific services | May break applications if profiles are too restrictive |

### Risks
- **Application breakage**: Strict profiles may prevent legitimate application behavior
- **Debugging complexity**: AppArmor denials can be difficult to troubleshoot
- **Performance**: Minimal overhead (~2-3% in most scenarios)
- **Profile maintenance**: Profiles need updates when applications change

---

## Base Configuration

### Location
`roles/base/tasks/updates.yml`  
`roles/base/tasks/services.yml`

### Auto Updates

| Parameter | Value | Description | Drawbacks |
|-----------|-------|-------------|-----------|
| `unattended-upgrades` | installed | Automatic security updates package | Updates may occasionally break services |
| `origins-pattern` | security, updates | Sources for updates | Security-only is safer but may miss important fixes |
| `Remove-Unused-Dependencies` | true | Cleans up orphaned packages | Rarely may remove needed dependencies |
| `Automatic-Reboot` | false | No automatic reboots | Security patches requiring reboot won't take effect until manual reboot |

### Disabled Services

| Service | Reason to Disable | Drawbacks if Needed |
|---------|-------------------|---------------------|
| `avahi-daemon` | mDNS service discovery (not needed on servers) | Breaks local network service discovery |
| `cups` | Printing service (not needed on headless servers) | Cannot print from server |
| `bluetooth` | Bluetooth support (not needed on servers) | No Bluetooth functionality |
| `rpcbind` | RPC port mapper (legacy, security risk) | Breaks NFS and RPC services |
| `nfs-common` | NFS client utilities | Cannot mount NFS shares |
| `nis` | Network Information Service (legacy) | Breaks NIS authentication |

### Risks
- **Update breakage**: Automatic updates may occasionally cause issues
- **Service dependencies**: Disabling services may break dependent applications
- **Reboot requirement**: Kernel updates require manual reboot to apply


## Testing

This playbook disables password authentication by default. Ensure you have:
1. SSH key-based authentication configured
2. Tested SSH access before running

After running, verify security controls:

```bash
# Check firewall status
ufw status verbose

# Check Fail2Ban
fail2ban-client status

# Check AppArmor
aa-status

# Verify SSH config
sshd -t
```
---