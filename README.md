# Home Network Security Monitoring Dashboard

A real-time security monitoring and threat intelligence system built to demonstrate security operations, network analysis, and data engineering capabilities.

![Dashboard Overview](screenshots/dashboard-main.png)

## 🎯 Project Overview

This project demonstrates the design and implementation of a comprehensive security monitoring solution for home network infrastructure. It collects security events from Ubiquiti UniFi network equipment, enriches them with threat intelligence, and presents actionable insights through interactive dashboards.

### Key Capabilities

- **Real-time Log Collection** - Automated syslog ingestion from network devices
- **Threat Intelligence Enrichment** - IP reputation scoring and geolocation
- **Security Event Analysis** - Authentication monitoring, network activity tracking
- **Interactive Visualization** - Grafana dashboards with multiple security views
- **Attack Simulation** - Kali Linux-based security testing scenarios

## 🏗️ Architecture

```
┌─────────────────┐
│  UDM-Pro        │  CEF Logs (syslog)
│  (192.168.7.1)  ├──────────────────┐
└─────────────────┘                  │
                                     │
┌─────────────────┐                  ▼
│  Kali Linux     │         ┌──────────────────┐
│  Attack VM      │────────▶│  Ubuntu VM       │
│  (VPN enabled)  │  Scans  │  Log Processor   │
└─────────────────┘         └────────┬─────────┘
                                     │
                            ┌────────┴─────────┐
                            ▼                  ▼
                    ┌──────────────┐  ┌──────────────┐
                    │ PostgreSQL   │  │ Threat Intel │
                    │ Database     │  │ APIs         │
                    └──────┬───────┘  │ - AbuseIPDB  │
                           │          │ - IPGeo      │
                           │          └──────────────┘
                           ▼
                    ┌──────────────┐
                    │   Grafana    │
                    │  Dashboard   │
                    │ :3000        │
                    └──────────────┘
```

## 🛠️ Technology Stack

### Infrastructure
- **VMware ESXi** - Virtualization platform (Cisco BE7000)
- **Ubuntu Server 22.04** - Log processing and database host
- **Kali Linux** - Security testing and attack simulation
- **Ubiquiti UDM-Pro** - Network gateway and security appliance

### Data Pipeline
- **Python 3** - Log parsing and enrichment
- **PostgreSQL 14** - Event storage and querying
- **Syslog-ng** - Log forwarding (UDM-Pro)
- **rsyslog** - Log reception (Ubuntu)

### Threat Intelligence
- **AbuseIPDB API** - IP reputation scoring
- **IPGeolocation API** - Geographic enrichment
- **Custom enrichment logic** - Threat level classification

### Visualization
- **Grafana** - Dashboard and alerting platform
- **Time-series analysis** - Event trending
- **Geographic mapping** - Attack source visualization

## 📊 Features

### Security Event Monitoring
- Admin access tracking (who, when, from where)
- Configuration change auditing
- WiFi client connection monitoring
- Authentication failure detection
- Network device activity logging

### Threat Intelligence
- Automatic IP reputation scoring
- Geographic source identification
- VPN/Tor exit node detection
- Threat level classification (High/Medium/Low)
- ASN and hosting provider identification

### Dashboards
- **Events Over Time** - Temporal analysis of security activity
- **Event Type Breakdown** - Categorized event distribution
- **Severity Analysis** - Risk-based event filtering
- **Top Source IPs** - Most active external addresses
- **Geographic Distribution** - Attack source countries
- **Threat Levels** - Security posture summary
- **Recent Events** - Real-time event stream

## 🚀 Quick Start

### Prerequisites
- VMware ESXi or similar hypervisor
- Ubuntu Server 22.04 VM (2GB RAM, 2 vCPUs minimum)
- Ubiquiti UDM-Pro or similar network device with syslog support
- API keys for AbuseIPDB and IPGeolocation (free tier)

### Installation

**1. Set up Ubuntu VM**
```bash
# Update system
sudo apt update && sudo apt upgrade -y

# Install dependencies
sudo apt install -y postgresql postgresql-contrib python3-pip python3-psycopg2 grafana rsyslog
```

**2. Configure PostgreSQL**
```bash
sudo -u postgres psql
```
```sql
CREATE DATABASE security_monitor;
CREATE USER secmon WITH PASSWORD 'your_password';
GRANT ALL PRIVILEGES ON DATABASE security_monitor TO secmon;
\q
```

**3. Create database schema**
```bash
psql -U secmon -d security_monitor -h localhost < schema.sql
```

**4. Install Python dependencies**
```bash
pip3 install psycopg2-binary requests python-dateutil
```

**5. Configure log parser**
```bash
# Edit configuration
sudo nano /usr/local/bin/security_parser.py

# Update:
# - Database password
# - API keys (AbuseIPDB, IPGeolocation)

# Make executable
sudo chmod +x /usr/local/bin/security_parser.py

# Create systemd service
sudo cp security-parser.service /etc/systemd/system/
sudo systemctl enable security-parser
sudo systemctl start security-parser
```

**6. Configure UDM-Pro**
- Settings → System → Advanced → Remote Logging
- Server: `<Ubuntu VM IP>`
- Port: `514`

- Settings → Cybersecure → Traffic Logging → SIEM Server
- IP: `<Ubuntu VM IP>`

**7. Set up Grafana**
```bash
sudo systemctl start grafana-server
sudo systemctl enable grafana-server
```

Access at `http://<Ubuntu VM IP>:3000` (default: admin/admin)

**8. Configure data source**
- Add PostgreSQL data source
- Host: localhost:5432
- Database: security_monitor
- User: secmon
- Import dashboard JSON

## 📸 Screenshots

### Main Dashboard
*Overview showing event timeline, geographic distribution, and threat levels*

### Event Analysis
*Detailed breakdown of event types and severity classifications*

### Threat Intelligence
*IP reputation scores and source country analysis*

## 🧪 Attack Simulation

The project includes Kali Linux for generating realistic security events:

### Port Scanning
```bash
# Basic scan
nmap -sS <target>

# Service detection
nmap -sV -p 22,80,443 <target>
```

### VPN-Based Geographic Testing
```bash
# Connect via ProtonVPN
sudo openvpn --config us.protonvpn.udp.ovpn --auth-user-pass auth.txt

# Verify location
curl ipinfo.io

# Generate traffic from different countries
```

## 📈 Metrics Collected

- **Total Events**: 500+ network and security events
- **Event Types**: 11+ distinct categories
- **Geographic Coverage**: Multiple countries with IP intelligence
- **Threat Levels**: High/Medium/Low classification
- **Time Range**: Real-time + historical analysis

## 🎓 Skills Demonstrated

### Security Operations
- SIEM configuration and log analysis
- Threat intelligence integration
- Security event correlation
- Incident detection and monitoring

### Data Engineering
- ETL pipeline design and implementation
- Real-time data processing
- Database schema design
- API integration and rate limiting

### Network Security
- Syslog configuration and forwarding
- Network traffic analysis
- Attack pattern recognition
- Security architecture design

### DevOps/Automation
- Python scripting and automation
- Systemd service management
- Infrastructure as Code concepts
- CI/CD-ready architecture

## 🔐 Security Considerations

- All sensitive credentials stored in environment variables
- Database access restricted to localhost
- API rate limiting implemented
- Private IP ranges excluded from threat intel queries
- Sample data clearly marked for demonstration purposes

## 📚 Future Enhancements

- [ ] Machine learning anomaly detection
- [ ] Automated threat response (blocking IPs)
- [ ] Email/Slack alerting integration
- [ ] Additional threat intel sources (VirusTotal, GreyNoise)
- [ ] Custom IDS rule creation
- [ ] Historical trend analysis and reporting
- [ ] Mobile dashboard application

## 🤝 Contributing

This is a portfolio project, but feedback and suggestions are welcome!

## 📄 License

This project is for educational and demonstration purposes.

## 👤 Author

**Andy Carse**
- 30+ years network engineering experience
- Transitioning to security-focused roles
- CompTIA Security+ candidate

## 🙏 Acknowledgments

- Ubiquiti UniFi for comprehensive logging capabilities
- AbuseIPDB and IPGeolocation for threat intelligence APIs
- Grafana community for visualization platform
- Open source security community

---

**Project Status**: Portfolio demonstration - fully functional with real and simulated data

**Last Updated**: October 2025