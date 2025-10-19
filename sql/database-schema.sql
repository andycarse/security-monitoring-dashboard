-- Security Monitoring Dashboard - Database Schema
-- PostgreSQL 14+
-- 
-- This schema creates the necessary tables and indexes for the security monitoring system
-- 
-- Usage:
--   psql -U secmon -d security_monitor -h localhost -f schema.sql

-- ============================================================================
-- TABLES
-- ============================================================================

-- Security Events Table
-- Stores all security and network events collected from network devices
CREATE TABLE IF NOT EXISTS security_events (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMP NOT NULL,
    event_type VARCHAR(100),
    category VARCHAR(50),
    severity INTEGER CHECK (severity BETWEEN 0 AND 10),
    source_ip INET,
    source_country VARCHAR(100),
    source_reputation INTEGER CHECK (source_reputation BETWEEN 0 AND 100),
    user_name VARCHAR(100),
    device_name VARCHAR(100),
    message TEXT,
    raw_log TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- IP Intelligence Table
-- Caches threat intelligence data for IP addresses to minimize API calls
CREATE TABLE IF NOT EXISTS ip_intelligence (
    ip INET PRIMARY KEY,
    reputation_score INTEGER CHECK (reputation_score BETWEEN 0 AND 100),
    threat_level VARCHAR(20) CHECK (threat_level IN ('clean', 'low', 'medium', 'high')),
    country VARCHAR(100),
    city VARCHAR(100),
    asn VARCHAR(100),
    is_vpn BOOLEAN DEFAULT FALSE,
    is_tor BOOLEAN DEFAULT FALSE,
    last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================================
-- INDEXES
-- ============================================================================

-- Performance indexes for common queries
CREATE INDEX IF NOT EXISTS idx_timestamp ON security_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_event_type ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_source_ip ON security_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_severity ON security_events(severity DESC);
CREATE INDEX IF NOT EXISTS idx_category ON security_events(category);
CREATE INDEX IF NOT EXISTS idx_created_at ON security_events(created_at DESC);

-- Composite index for time-based queries with filters
CREATE INDEX IF NOT EXISTS idx_timestamp_severity ON security_events(timestamp DESC, severity DESC);
CREATE INDEX IF NOT EXISTS idx_timestamp_category ON security_events(timestamp DESC, category);

-- IP intelligence lookup index
CREATE INDEX IF NOT EXISTS idx_ip_last_updated ON ip_intelligence(last_updated DESC);
CREATE INDEX IF NOT EXISTS idx_threat_level ON ip_intelligence(threat_level);

-- ============================================================================
-- VIEWS
-- ============================================================================

-- Recent High Severity Events
CREATE OR REPLACE VIEW recent_critical_events AS
SELECT 
    timestamp,
    event_type,
    source_ip,
    user_name,
    message,
    severity
FROM security_events
WHERE severity >= 7
  AND timestamp > NOW() - INTERVAL '24 hours'
ORDER BY timestamp DESC;

-- Top Threat Sources
CREATE OR REPLACE VIEW top_threat_sources AS
SELECT 
    e.source_ip,
    i.country,
    i.threat_level,
    i.reputation_score,
    COUNT(*) as event_count,
    MAX(e.timestamp) as last_seen
FROM security_events e
LEFT JOIN ip_intelligence i ON e.source_ip = i.ip
WHERE e.source_ip IS NOT NULL
  AND e.timestamp > NOW() - INTERVAL '7 days'
GROUP BY e.source_ip, i.country, i.threat_level, i.reputation_score
HAVING COUNT(*) > 5
ORDER BY event_count DESC;

-- Daily Event Summary
CREATE OR REPLACE VIEW daily_event_summary AS
SELECT 
    DATE(timestamp) as date,
    category,
    event_type,
    COUNT(*) as event_count,
    AVG(severity) as avg_severity,
    COUNT(DISTINCT source_ip) as unique_sources
FROM security_events
WHERE timestamp > NOW() - INTERVAL '30 days'
GROUP BY DATE(timestamp), category, event_type
ORDER BY date DESC, event_count DESC;

-- ============================================================================
-- FUNCTIONS
-- ============================================================================

-- Function to clean old events (data retention)
CREATE OR REPLACE FUNCTION cleanup_old_events(retention_days INTEGER DEFAULT 90)
RETURNS INTEGER AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE FROM security_events 
    WHERE timestamp < NOW() - (retention_days || ' days')::INTERVAL;
    
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    
    RETURN deleted_count;
END;
$$ LANGUAGE plpgsql;

-- Function to refresh stale IP intelligence
CREATE OR REPLACE FUNCTION cleanup_stale_ip_intel(max_age_days INTEGER DEFAULT 30)
RETURNS INTEGER AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE FROM ip_intelligence 
    WHERE last_updated < NOW() - (max_age_days || ' days')::INTERVAL;
    
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    
    RETURN deleted_count;
END;
$$ LANGUAGE plpgsql;

-- ============================================================================
-- SAMPLE DATA (Optional - for testing)
-- ============================================================================

-- Uncomment to insert sample events for testing
/*
INSERT INTO security_events (timestamp, event_type, category, severity, source_ip, user_name, message, raw_log)
VALUES 
(NOW() - INTERVAL '1 hour', 'Admin Accessed UniFi Network', 'System', 1, '192.168.1.100', 'admin', 'Admin logged into system', 'sample'),
(NOW() - INTERVAL '2 hours', 'WiFi Client Connected', 'Monitoring', 1, NULL, 'iPhone', 'Client connected to WiFi', 'sample'),
(NOW() - INTERVAL '3 hours', 'SSH Brute Force Attempt', 'Security', 9, '103.253.145.89', 'root', 'Multiple failed login attempts', 'sample'),
(NOW() - INTERVAL '4 hours', 'Port Scan Detected', 'Security', 7, '185.220.101.50', NULL, 'Suspicious port scanning activity', 'sample');

INSERT INTO ip_intelligence (ip, reputation_score, threat_level, country, city, asn, is_vpn, is_tor, last_updated)
VALUES 
('103.253.145.89', 85, 'high', 'China', 'Beijing', 'AS4134 Chinanet', false, false, NOW()),
('185.220.101.50', 95, 'high', 'Germany', 'Frankfurt', 'AS16276 OVH', false, true, NOW());
*/

-- ============================================================================
-- MAINTENANCE
-- ============================================================================

-- Analyze tables for query optimization
ANALYZE security_events;
ANALYZE ip_intelligence;

-- ============================================================================
-- GRANTS
-- ============================================================================

-- Grant permissions to secmon user
GRANT SELECT, INSERT, UPDATE, DELETE ON security_events TO secmon;
GRANT SELECT, INSERT, UPDATE, DELETE ON ip_intelligence TO secmon;
GRANT USAGE, SELECT ON SEQUENCE security_events_id_seq TO secmon;

-- Grant read-only access for reporting (optional)
-- CREATE USER readonly WITH PASSWORD 'readonly_password';
-- GRANT SELECT ON security_events TO readonly;
-- GRANT SELECT ON ip_intelligence TO readonly;
-- GRANT SELECT ON recent_critical_events TO readonly;
-- GRANT SELECT ON top_threat_sources TO readonly;
-- GRANT SELECT ON daily_event_summary TO readonly;

-- ============================================================================
-- COMMENTS
-- ============================================================================

COMMENT ON TABLE security_events IS 'Stores all security and network events from monitored devices';
COMMENT ON TABLE ip_intelligence IS 'Caches threat intelligence data for IP addresses';
COMMENT ON COLUMN security_events.severity IS 'Event severity from 0 (informational) to 10 (critical)';
COMMENT ON COLUMN security_events.source_ip IS 'Source IP address of the event (if applicable)';
COMMENT ON COLUMN ip_intelligence.reputation_score IS 'IP reputation score from 0 (clean) to 100 (malicious)';
COMMENT ON COLUMN ip_intelligence.threat_level IS 'Classified threat level: clean, low, medium, high';

-- ============================================================================
-- VERIFICATION
-- ============================================================================

-- Verify tables were created
SELECT table_name, table_type 
FROM information_schema.tables 
WHERE table_schema = 'public' 
ORDER BY table_name;

-- Verify indexes were created
SELECT indexname, tablename 
FROM pg_indexes 
WHERE schemaname = 'public' 
ORDER BY tablename, indexname;

-- Show table sizes
SELECT 
    schemaname,
    tablename,
    pg_size_pretty(pg_total_relation_size(schemaname||'.'||tablename)) AS size
FROM pg_tables
WHERE schemaname = 'public'
ORDER BY pg_total_relation_size(schemaname||'.'||tablename) DESC;

-- ============================================================================
-- END OF SCHEMA
-- ============================================================================

VACUUM ANALYZE;

\echo 'Database schema created successfully!'
\echo 'Tables: security_events, ip_intelligence'
\echo 'Views: recent_critical_events, top_threat_sources, daily_event_summary'
\echo 'Functions: cleanup_old_events(), cleanup_stale_ip_intel()'