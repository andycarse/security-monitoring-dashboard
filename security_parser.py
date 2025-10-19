#!/usr/bin/env python3
"""
Security Log Parser and Enrichment
Monitors syslog for security events, enriches with threat intelligence, stores in PostgreSQL
"""

import re
import sys
import time
import requests
import psycopg2
from datetime import datetime
from collections import defaultdict
import logging

# Configuration
DB_CONFIG = {
    'dbname': 'security_monitor',
    'user': 'secmon',
    'password': 'YourStrongPassword123!',  # Change this to your actual password
    'host': 'localhost'
}

API_KEYS = {
    'abuseipdb': 'b37b1d0a35b47d4523b6aebce9cb158e7e74951178654dbd26cfcde80cc1f134cbe2856925fa39ab',  # key
    'ipgeolocation': '9c293ea9c7cc40ad9f5e84f807c29ffd'  # key
}

SYSLOG_FILE = '/var/log/syslog'

# IP Intelligence Cache (to avoid repeated API calls)
ip_cache = {}
cache_timeout = 3600  # 1 hour

# Rate limiting
last_api_call = defaultdict(float)
api_call_interval = 1  # seconds between API calls

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/var/log/security_parser.log'),
        logging.StreamHandler()
    ]
)

def connect_db():
    """Connect to PostgreSQL database"""
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        return conn
    except Exception as e:
        logging.error(f"Database connection failed: {e}")
        return None

def parse_cef_log(log_line):
    """Parse CEF (Common Event Format) logs from UDM-Pro"""
    cef_pattern = r'CEF:\s*(\d+)\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|(.+)'
    match = re.search(cef_pattern, log_line)
    
    if not match:
        return None
    
    # Extract timestamp from syslog format
    timestamp_pattern = r'^(\w{3}\s+\d+\s+\d+:\d+:\d+)'
    ts_match = re.search(timestamp_pattern, log_line)
    timestamp = datetime.strptime(ts_match.group(1) + f' {datetime.now().year}', 
                                   '%b %d %H:%M:%S %Y') if ts_match else datetime.now()
    
    event = {
        'timestamp': timestamp,
        'cef_version': match.group(1),
        'device_vendor': match.group(2),
        'device_product': match.group(3),
        'device_version': match.group(4),
        'signature_id': match.group(5),
        'event_name': match.group(6),
        'severity': int(match.group(7)),
        'extensions': {}
    }
    
    # Parse extensions (key=value pairs)
    extensions = match.group(8)
    ext_pattern = r'(\w+)=([^\s]+(?:\s+[^\w=]+)?)'
    for ext_match in re.finditer(ext_pattern, extensions):
        key = ext_match.group(1)
        value = ext_match.group(2).strip()
        event['extensions'][key] = value
    
    return event

def parse_auth_log(log_line):
    """Parse authentication events from auth.log style entries"""
    event = None
    
    # Parse sudo commands
    sudo_pattern = r'sudo:\s+(\w+)\s+:.*USER=(\w+)\s+;\s+COMMAND=(.+)'
    match = re.search(sudo_pattern, log_line)
    if match:
        timestamp_pattern = r'^(\w{3}\s+\d+\s+\d+:\d+:\d+)'
        ts_match = re.search(timestamp_pattern, log_line)
        timestamp = datetime.strptime(ts_match.group(1) + f' {datetime.now().year}', 
                                       '%b %d %H:%M:%S %Y') if ts_match else datetime.now()
        
        event = {
            'timestamp': timestamp,
            'event_type': 'sudo_command',
            'category': 'Authentication',
            'severity': 1,
            'user_name': match.group(1),
            'target_user': match.group(2),
            'command': match.group(3),
            'source_ip': None
        }
    
    # Parse authentication failures
    fail_pattern = r'authentication failure.*user=(\w+)'
    match = re.search(fail_pattern, log_line)
    if match:
        timestamp_pattern = r'^(\w{3}\s+\d+\s+\d+:\d+:\d+)'
        ts_match = re.search(timestamp_pattern, log_line)
        timestamp = datetime.strptime(ts_match.group(1) + f' {datetime.now().year}', 
                                       '%b %d %H:%M:%S %Y') if ts_match else datetime.now()
        
        event = {
            'timestamp': timestamp,
            'event_type': 'auth_failure',
            'category': 'Authentication',
            'severity': 5,
            'user_name': match.group(1),
            'source_ip': None
        }
    
    return event

def get_ip_intelligence(ip_address):
    """Enrich IP with threat intelligence from APIs"""
    if not ip_address or ip_address.startswith('192.168.') or ip_address.startswith('10.'):
        return None  # Skip private IPs
    
    # Check cache
    if ip_address in ip_cache:
        cache_entry = ip_cache[ip_address]
        if time.time() - cache_entry['timestamp'] < cache_timeout:
            return cache_entry['data']
    
    intel = {
        'ip': ip_address,
        'reputation_score': 0,
        'threat_level': 'clean',
        'country': None,
        'city': None,
        'asn': None,
        'is_vpn': False,
        'is_tor': False
    }
    
    try:
        # Rate limiting
        now = time.time()
        if now - last_api_call['abuseipdb'] < api_call_interval:
            time.sleep(api_call_interval)
        
        # AbuseIPDB check
        headers = {
            'Key': API_KEYS['abuseipdb'],
            'Accept': 'application/json'
        }
        params = {'ipAddress': ip_address, 'maxAgeInDays': 90}
        
        response = requests.get(
            'https://api.abuseipdb.com/api/v2/check',
            headers=headers,
            params=params,
            timeout=5
        )
        last_api_call['abuseipdb'] = time.time()
        
        if response.status_code == 200:
            data = response.json().get('data', {})
            intel['reputation_score'] = data.get('abuseConfidenceScore', 0)
            intel['is_tor'] = data.get('isTor', False)
            
            if intel['reputation_score'] > 75:
                intel['threat_level'] = 'high'
            elif intel['reputation_score'] > 25:
                intel['threat_level'] = 'medium'
            else:
                intel['threat_level'] = 'low'
        
        # Rate limiting for second API
        if time.time() - last_api_call['ipgeo'] < api_call_interval:
            time.sleep(api_call_interval)
        
        # IPGeolocation for location data
        geo_params = {'apiKey': API_KEYS['ipgeolocation'], 'ip': ip_address}
        geo_response = requests.get(
            'https://api.ipgeolocation.io/ipgeo',
            params=geo_params,
            timeout=5
        )
        last_api_call['ipgeo'] = time.time()
        
        if geo_response.status_code == 200:
            geo_data = geo_response.json()
            intel['country'] = geo_data.get('country_name')
            intel['city'] = geo_data.get('city')
            intel['asn'] = geo_data.get('organization')
        
        # Cache the result
        ip_cache[ip_address] = {
            'timestamp': time.time(),
            'data': intel
        }
        
        logging.info(f"Enriched IP {ip_address}: {intel['country']}, threat={intel['threat_level']}")
        
    except Exception as e:
        logging.error(f"Error enriching IP {ip_address}: {e}")
    
    return intel

def store_event(conn, event, ip_intel=None):
    """Store security event in database"""
    try:
        cursor = conn.cursor()
        
        # Store IP intelligence if available
        if ip_intel:
            cursor.execute("""
                INSERT INTO ip_intelligence 
                (ip, reputation_score, threat_level, country, city, asn, is_vpn, is_tor, last_updated)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NOW())
                ON CONFLICT (ip) DO UPDATE SET
                    reputation_score = EXCLUDED.reputation_score,
                    threat_level = EXCLUDED.threat_level,
                    country = EXCLUDED.country,
                    city = EXCLUDED.city,
                    asn = EXCLUDED.asn,
                    is_vpn = EXCLUDED.is_vpn,
                    is_tor = EXCLUDED.is_tor,
                    last_updated = NOW()
            """, (
                ip_intel['ip'],
                ip_intel['reputation_score'],
                ip_intel['threat_level'],
                ip_intel['country'],
                ip_intel['city'],
                ip_intel['asn'],
                ip_intel['is_vpn'],
                ip_intel['is_tor']
            ))
        
        # Store security event
        cursor.execute("""
            INSERT INTO security_events 
            (timestamp, event_type, category, severity, source_ip, source_country, 
             source_reputation, user_name, device_name, message, raw_log)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (
            event.get('timestamp'),
            event.get('event_type'),
            event.get('category'),
            event.get('severity'),
            event.get('source_ip'),
            ip_intel['country'] if ip_intel else None,
            ip_intel['reputation_score'] if ip_intel else None,
            event.get('user_name'),
            event.get('device_name'),
            event.get('message'),
            event.get('raw_log')
        ))
        
        conn.commit()
        cursor.close()
        
    except Exception as e:
        logging.error(f"Error storing event: {e}")
        conn.rollback()

def process_cef_event(cef_event, raw_log):
    """Convert CEF event to our standard format"""
    ext = cef_event['extensions']
    
    # Extract source IP (handle IPv6 addresses)
    source_ip = ext.get('src', '').strip()
    if ':' in source_ip and not source_ip.startswith('['):
        # IPv6 address, extract just the IP
        source_ip = source_ip.split(':')[0] if source_ip.count(':') < 3 else None
    
    event = {
        'timestamp': cef_event['timestamp'],
        'event_type': cef_event['event_name'],
        'category': ext.get('UNIFIcategory', 'System'),
        'severity': cef_event['severity'],
        'source_ip': source_ip if source_ip else None,
        'user_name': ext.get('UNIFIadmin', ext.get('UNIFIclientAlias')),
        'device_name': ext.get('UNIFIhost'),
        'message': ext.get('msg', ''),
        'raw_log': raw_log
    }
    
    return event

def tail_file(filename):
    """Tail a file like 'tail -f'"""
    with open(filename, 'r') as f:
        # Go to end of file
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.1)
                continue
            yield line

def main():
    """Main processing loop"""
    logging.info("Starting Security Log Parser...")
    
    # Test database connection
    conn = connect_db()
    if not conn:
        logging.error("Failed to connect to database. Exiting.")
        sys.exit(1)
    
    logging.info("Database connected successfully")
    
    # Test API keys
    if API_KEYS['abuseipdb'] == 'YOUR_ABUSEIPDB_API_KEY':
        logging.warning("AbuseIPDB API key not configured!")
    if API_KEYS['ipgeolocation'] == 'YOUR_IPGEOLOCATION_API_KEY':
        logging.warning("IPGeolocation API key not configured!")
    
    logging.info(f"Monitoring {SYSLOG_FILE} for security events...")
    
    try:
        for line in tail_file(SYSLOG_FILE):
            # Parse CEF logs from UDM-Pro
            if 'CEF:' in line or 'CEF: ' in line:
                print(f"DEBUG: Found CEF line")
                cef_event = parse_cef_log(line)
                print(f"DEBUG: Parsed CEF event: {cef_event}")
                if cef_event:
                    event = process_cef_event(cef_event, line)
                    print(f"DEBUG: Processed event: {event}")
                    # Enrich with IP intelligence if external IP present
                    ip_intel = None
                    if event['source_ip']:
                        ip_intel = get_ip_intelligence(event['source_ip'])
                    
                    store_event(conn, event, ip_intel)
                    logging.info(f"Stored event: {event['event_type']} from {event.get('user_name', 'unknown')}")
            
            # Parse authentication logs (won't find in syslog, but keep for future)
            elif 'sudo:' in line or 'authentication failure' in line:
                auth_event = parse_auth_log(line)
                if auth_event:
                    auth_event['raw_log'] = line
                    auth_event['message'] = line.strip()
                    store_event(conn, auth_event)
                    logging.info(f"Stored auth event: {auth_event['event_type']}")
    
    except KeyboardInterrupt:
        logging.info("Shutting down...")
        conn.close()
        sys.exit(0)
    except Exception as e:
        logging.error(f"Fatal error: {e}")
        conn.close()
        sys.exit(1)

if __name__ == '__main__':
    main()
