# Installation Guide

Complete step-by-step installation guide for the Security Monitoring Dashboard.

## Table of Contents
1. [Prerequisites](#prerequisites)
2. [Infrastructure Setup](#infrastructure-setup)
3. [Ubuntu VM Configuration](#ubuntu-vm-configuration)
4. [Database Setup](#database-setup)
5. [Log Parser Installation](#log-parser-installation)
6. [UDM-Pro Configuration](#udm-pro-configuration)
7. [Grafana Setup](#grafana-setup)
8. [Verification](#verification)
9. [Troubleshooting](#troubleshooting)

---

## Prerequisites

### Hardware Requirements
- **VMware ESXi** or equivalent hypervisor
- **Minimum Resources per VM:**
  - Ubuntu: 2GB RAM, 2 vCPUs, 50GB disk
  - Kali (optional): 2GB RAM, 2 vCPUs, 20GB disk

### Network Requirements
- Ubiquiti UDM-Pro (or compatible device with syslog support)
- Static IP address for Ubuntu VM
- Network connectivity between all components

### API Keys (Free Tier)
- **AbuseIPDB**: https://www.abuseipdb.com/register (1,000 checks/day)
- **IPGeolocation**: https://ipgeolocation.io/signup.html (1,000 requests/day)

---

## Infrastructure Setup

### 1. Create Ubuntu VM

**VMware ESXi:**
1. Download Ubuntu Server 22.04 LTS ISO
2. Create new VM:
   - Name: `security-monitor`
   - OS: Linux → Ubuntu Linux (64-bit)
   - CPU: 2 vCPUs
   - Memory: 4GB (2GB minimum)
   - Disk: 50GB thin provisioned
   - Network: VM Network (bridged to your LAN)

3. Install Ubuntu:
   - Language: English
   - Keyboard: Your layout
   - Network: Configure static IP (e.g., 192.168.7.166)
   - Username: `andy` (or your preference)
   - Install OpenSSH server: **Yes**
   - No additional packages needed

4. After installation, update:
```bash
sudo apt update && sudo apt upgrade -y
sudo reboot
```

### 2. Verify Network Connectivity

```bash
# Check IP address
ip addr show

# Test connectivity to gateway
ping -c 3 192.168.7.1

# Test internet
ping -c 3 8.8.8.8

# Test DNS
ping -c 3 google.com
```

---

## Ubuntu VM Configuration

### 1. Set Static IP (if not done during install)

```bash
sudo nano /etc/netplan/00-installer-config.yaml
```

Configure:
```yaml
network:
  version: 2
  ethernets:
    ens160:  # Your interface name
      addresses:
        - 192.168.7.166/24
      routes:
        - to: default
          via: 192.168.7.1
      nameservers:
        addresses:
          - 8.8.8.8
          - 1.1.1.1
```

Apply:
```bash
sudo netplan apply
```

### 2. Install Required Packages

```bash
# System updates
sudo apt update

# Core packages
sudo apt install -y \
  postgresql postgresql-contrib \
  python3 python3-pip \
  rsyslog \
  software-properties-common \
  wget \
  curl \
  vim \
  git

# Python dependencies
pip3 install psycopg2-binary requests python-dateutil
```

### 3. Configure rsyslog to Receive Logs

```bash
sudo nano /etc/rsyslog.conf
```

Uncomment these lines:
```
module(load="imudp")
input(type="imudp" port="514")
```

Restart rsyslog:
```bash
sudo systemctl restart rsyslog
sudo systemctl enable rsyslog
```

Verify it's listening:
```bash
sudo ss -ulnp | grep 514
```

Should show rsyslog listening on UDP port 514.

---

## Database Setup

### 1. Start PostgreSQL

```bash
sudo systemctl start postgresql
sudo systemctl enable postgresql
```

### 2. Create Database and User

```bash
sudo -u postgres psql
```

In PostgreSQL prompt:
```sql
-- Create database
CREATE DATABASE security_monitor;

-- Create user with password
CREATE USER secmon WITH PASSWORD 'ChooseStrongPassword123!';

-- Grant privileges
GRANT ALL PRIVILEGES ON DATABASE security_monitor TO secmon;

-- Exit
\q
```

### 3. Create Database Schema

```bash
# Connect to database
psql -U secmon -d security_monitor -h localhost
```

Create tables:
```sql
-- Security events table
CREATE TABLE security_events (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMP NOT NULL,
    event_type VARCHAR(100),
    category VARCHAR(50),
    severity INTEGER,
    source_ip INET,
    source_country VARCHAR(100),
    source_reputation INTEGER,
    user_name VARCHAR(100),
    device_name VARCHAR(100),
    message TEXT,
    raw_log TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- IP intelligence cache table
CREATE TABLE ip_intelligence (
    ip INET PRIMARY KEY,
    reputation_score INTEGER,
    threat_level VARCHAR(20),
    country VARCHAR(100),
    city VARCHAR(100),
    asn VARCHAR(100),
    is_vpn BOOLEAN,
    is_tor BOOLEAN,
    last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create indexes for performance
CREATE INDEX idx_timestamp ON security_events(timestamp);
CREATE INDEX idx_event_type ON security_events(event_type);
CREATE INDEX idx_source_ip ON security_events(source_ip);
CREATE INDEX idx_severity ON security_events(severity);

-- Exit
\q
```

### 4. Test Database Connection

```bash
psql -U secmon -d security_monitor -h localhost -c "SELECT NOW();"
```

Should return current timestamp.

---

## Log Parser Installation

### 1. Download Parser Script

Copy the `security_parser.py` script to the VM:

```bash
# Create directory
sudo mkdir -p /usr/local/bin

# Copy or create the file
sudo nano /usr/local/bin/security_parser.py
```

Paste the parser code (from repository).

### 2. Configure Parser

Edit the configuration section:

```bash
sudo nano /usr/local/bin/security_parser.py
```

Update these values:
```python
# Database configuration
DB_CONFIG = {
    'dbname': 'security_monitor',
    'user': 'secmon',
    'password': 'YourDatabasePassword',  # Change this!
    'host': 'localhost'
}

# API Keys
API_KEYS = {
    'abuseipdb': 'your_abuseipdb_api_key',        # Get from abuseipdb.com
    'ipgeolocation': 'your_ipgeolocation_api_key'  # Get from ipgeolocation.io
}
```

### 3. Make Executable

```bash
sudo chmod +x /usr/local/bin/security_parser.py
```

### 4. Test Parser

```bash
# Test run (Ctrl+C to stop after a few seconds)
sudo python3 /usr/local/bin/security_parser.py
```

Should see:
```
Starting Security Log Parser...
Database connected successfully
Monitoring /var/log/syslog for security events...
```

### 5. Create Systemd Service

```bash
sudo nano /etc/systemd/system/security-parser.service
```

Add:
```ini
[Unit]
Description=Security Log Parser and Enrichment
After=network.target postgresql.service

[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 /usr/local/bin/security_parser.py
Restart=always
RestartSec=10
StandardOutput=append:/var/log/security_parser.log
StandardError=append:/var/log/security_parser.log

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable security-parser
sudo systemctl start security-parser
```

Check status:
```bash
sudo systemctl status security-parser
```

View logs:
```bash
sudo tail -f /var/log/security_parser.log
```

---

## UDM-Pro Configuration

### 1. Enable SSH Access (if needed)

1. Log into UDM-Pro web interface
2. Settings → System → Advanced → Device Authentication
3. Enable SSH
4. Set password

### 2. Configure Syslog-ng for Remote Logging

SSH to UDM-Pro:
```bash
ssh root@192.168.7.1
```

Create remote logging configuration:
```bash
vi /etc/syslog-ng/conf.d/remote.conf
```

Add:
```
destination d_remote_syslog {
    udp("192.168.7.166" port(514));
};

log {
    source(s_src);
    destination(d_remote_syslog);
};
```

Restart syslog-ng:
```bash
killall -HUP syslog-ng
```

### 3. Configure SIEM Server (Web UI)

1. Settings → Cybersecure → Traffic Logging
2. SIEM Server: `192.168.7.166`
3. Save changes

### 4. Verify Log Forwarding

On Ubuntu VM:
```bash
sudo tcpdump -i ens160 port 514 -n
```

Should see packets from UDM-Pro (192.168.7.1).

Check syslog:
```bash
sudo tail -f /var/log/syslog | grep clancarse
```

Should see CEF-formatted logs from UDM-Pro.

---

## Grafana Setup

### 1. Install Grafana

```bash
# Add Grafana repository
wget -q -O - https://packages.grafana.com/gpg.key | sudo apt-key add -
echo "deb https://packages.grafana.com/oss/deb stable main" | sudo tee /etc/apt/sources.list.d/grafana.list

# Install
sudo apt update
sudo apt install grafana -y
```

### 2. Start Grafana

```bash
sudo systemctl start grafana-server
sudo systemctl enable grafana-server
```

### 3. Access Grafana

Open browser: `http://192.168.7.166:3000`

Default credentials:
- Username: `admin`
- Password: `admin`

You'll be prompted to change the password.

### 4. Add PostgreSQL Data Source

1. Click ☰ menu → Connections → Data sources
2. Click "Add data source"
3. Select "PostgreSQL"
4. Configure:
   - **Name:** Security Monitor DB
   - **Host:** localhost:5432
   - **Database:** security_monitor
   - **User:** secmon
   - **Password:** (your database password)
   - **TLS/SSL Mode:** disable
   - **Version:** 14
5. Click "Save & test"

Should see: "Database Connection OK"

### 5. Import Dashboard

Option A: Manual creation (follow dashboard creation guide)

Option B: Import JSON (if provided):
1. Click ☰ menu → Dashboards → Import
2. Upload JSON file or paste JSON
3. Select "Security Monitor DB" as data source
4. Click Import

### 6. Configure Auto-Refresh

On your dashboard:
1. Click refresh dropdown (top right)
2. Select "30s" or "1m"
3. Save dashboard

---

## Verification

### 1. Check Data Pipeline

**Verify logs arriving:**
```bash
sudo tail -f /var/log/syslog | grep CEF
```

**Check database has events:**
```bash
psql -U secmon -d security_monitor -h localhost -c "SELECT COUNT(*) FROM security_events;"
```

**Check IP intelligence:**
```bash
psql -U secmon -d security_monitor -h localhost -c "SELECT * FROM ip_intelligence LIMIT 5;"
```

### 2. Generate Test Events

**Access UDM-Pro web UI** (generates admin access event)

**Connect/disconnect WiFi device** (generates connection events)

**From another machine:**
```bash
# Port scan (if you have nmap)
nmap -p 80,443 192.168.7.1
```

### 3. Verify in Grafana

1. Open dashboard
2. Check panels populate with data
3. Verify time ranges are correct
4. Test refresh functionality

---

## Troubleshooting

### Logs Not Arriving

**Check rsyslog is running:**
```bash
sudo systemctl status rsyslog
```

**Check port 514 is listening:**
```bash
sudo ss -ulnp | grep 514
```

**Test from UDM-Pro:**
```bash
# On UDM-Pro
logger -n 192.168.7.166 -P 514 "Test message"
```

**Check Ubuntu syslog:**
```bash
sudo tail -f /var/log/syslog
```

### Parser Not Working

**Check service status:**
```bash
sudo systemctl status security-parser
```

**View logs:**
```bash
sudo tail -f /var/log/security_parser.log
```

**Test database connection:**
```bash
psql -U secmon -d security_monitor -h localhost -c "SELECT 1;"
```

**Check Python dependencies:**
```bash
pip3 list | grep -E "psycopg2|requests"
```

### Grafana Not Showing Data

**Verify data source connection:**
- Grafana → Connections → Data sources → Security Monitor DB
- Click "Test" button

**Check time range:**
- Ensure time range covers when events occurred
- Try "Last 90 days" to be safe

**Test query manually:**
```bash
psql -U secmon -d security_monitor -h localhost -c "SELECT COUNT(*) FROM security_events WHERE timestamp > NOW() - INTERVAL '24 hours';"
```

**Check panel queries:**
- Edit panel → View query
- Check for syntax errors
- Verify table/column names

### No External IPs Being Enriched

**Check API keys are configured:**
```bash
sudo grep "abuseipdb\|ipgeolocation" /usr/local/bin/security_parser.py
```

**Test API access:**
```bash
# Test AbuseIPDB
curl -G https://api.abuseipdb.com/api/v2/check \
  --data-urlencode "ipAddress=8.8.8.8" \
  -H "Key: YOUR_API_KEY" \
  -H "Accept: application/json"
```

**Check parser logs for API errors:**
```bash
sudo grep -i "error\|api" /var/log/security_parser.log
```

---

## Performance Tuning

### Database Optimization

```sql
-- Analyze tables for query optimization
ANALYZE security_events;
ANALYZE ip_intelligence;

-- Vacuum to reclaim space
VACUUM ANALYZE;
```

### Log Rotation

```bash
sudo nano /etc/logrotate.d/security-parser
```

Add:
```
/var/log/security_parser.log {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
}
```

### Data Retention

```sql
-- Delete events older than 90 days
DELETE FROM security_events WHERE timestamp < NOW() - INTERVAL '90 days';

-- Update IP intelligence older than 30 days
DELETE FROM ip_intelligence WHERE last_updated < NOW() - INTERVAL '30 days';
```

---

## Security Hardening

### 1. Restrict PostgreSQL Access

```bash
sudo nano /etc/postgresql/14/main/pg_hba.conf
```

Ensure only localhost can connect:
```
local   all             all                                     peer
host    all             all             127.0.0.1/32            md5
```

### 2. Firewall Configuration

```bash
# Allow only necessary ports
sudo ufw allow 22/tcp    # SSH
sudo ufw allow 514/udp   # Syslog
sudo ufw allow 3000/tcp  # Grafana (from local network only)
sudo ufw enable
```

### 3. Secure API Keys

Consider using environment variables:
```bash
export ABUSEIPDB_KEY="your_key"
export IPGEO_KEY="your_key"
```

Update parser to read from environment.

### 4. Regular Updates

```bash
# Weekly updates
sudo apt update && sudo apt upgrade -y
```

---

## Next Steps

1. **Customize dashboards** - Add panels specific to your needs
2. **Configure alerting** - Set up Grafana alerts for critical events
3. **Add more data sources** - Integrate additional network devices
4. **Implement automation** - Auto-block malicious IPs
5. **Backup regularly** - Database and configuration files

---

## Support

For issues or questions:
- Check troubleshooting section above
- Review parser logs: `/var/log/security_parser.log`
- Verify configurations match this guide
- Test components individually to isolate issues

---

**Installation complete!** You should now have a fully functional security monitoring system.