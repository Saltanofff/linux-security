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

### Server Hardening Playbook

#### Target System

- **Operating System:** Ubuntu 22.04 LTS

#### Overview

Defense-in-depth security hardening for Ubuntu 22.04 servers addressing:

| Attack Vector               | Control              |
| --------------------------- | -------------------- |
| SSH brute force             | SSH hardening, Fail2Ban |
| Service exploitation        | UFW firewall, minimal services |
| Unnecessary services        | Service minimization |
| Kernel exploitation         | sysctl hardening     |
| Unpatched software          | Auto updates         |
| Misconfigured network stack | Kernel parameters    |
| Post-compromise             | AppArmor MAC         |

## Directory Structure

```
server-hardening/
├── hardening.yml              # Main playbook
├── inventory.yml              # Server inventory (edit for your hosts)
├── group_vars/
│   └── all.yml                # Security variables (customize here)
└── roles/
    ├── base                   # System updates & service minimization
    ├── firewall               # UFW configuration
    ├── ssh_hardening          # SSH daemon hardening
    ├── intrusion_prevention   # Fail2Ban
    ├── kernel_hardening       # sysctl parameters
    └── apparmor               # Mandatory access control
```

## Quick Start

### 1. Configure Inventory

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

### 2. Customize Security Variables (Optional)

Edit `group_vars/all.yml` to customize:
- SSH port and authentication settings
- Allowed firewall ports
- Disabled services
- Kernel hardening parameters
- Fail2Ban settings

### 3. Run the Playbook

```bash
# Full hardening
ansible-playbook -i inventory.yml hardening.yml

# Dry run (check mode)
ansible-playbook -i inventory.yml hardening.yml --check

# Run specific role
ansible-playbook -i inventory.yml hardening.yml --tags ssh
ansible-playbook -i inventory.yml hardening.yml --tags firewall
ansible-playbook -i inventory.yml hardening.yml --tags validation
```

## Available Tags

| Tag                  | Description                    |
| -------------------- | ------------------------------ |
| `base`               | System updates and services    |
| `firewall`           | UFW configuration              |
| `ssh`                | SSH hardening                  |
| `intrusion_prevention` | Fail2Ban installation        |
| `kernel_hardening`   | sysctl parameters              |
| `apparmor`           | AppArmor profiles              |
| `validation`         | Security verification tasks    |

## Important Notes

### SSH Access Warning

This playbook disables password authentication by default. Ensure you have:
1. SSH key-based authentication configured
2. Tested SSH access before running

### Rollback

To rollback changes:
```bash
# SSH config backup is at /etc/ssh/sshd_config.backup
```

## Testing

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
