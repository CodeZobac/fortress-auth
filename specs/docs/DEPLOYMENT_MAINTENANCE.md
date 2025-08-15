# Deployment and Maintenance Documentation

## Overview

This document provides comprehensive guidance for deploying, maintaining, and operating the custom authentication system in production environments with a focus on security, reliability, and performance.

## Pre-Deployment Requirements

### 1. Infrastructure Prerequisites

#### Hardware Requirements

**Minimum Production Specifications:**

- **CPU**: 4 cores, 2.4GHz minimum
- **RAM**: 16GB minimum (32GB recommended)
- **Storage**: 500GB SSD with IOPS > 3000
- **Network**: 1Gbps connection with low latency

**Recommended Production Specifications:**

- **CPU**: 8 cores, 3.0GHz or higher
- **RAM**: 64GB for optimal performance
- **Storage**: 1TB NVMe SSD with IOPS > 10000
- **Network**: 10Gbps connection with redundancy

#### Software Requirements

**Operating System:**

- Ubuntu 22.04 LTS (recommended)
- CentOS 8 or RHEL 8+
- Debian 11+

**Runtime Environment:**

- Python 3.11+ with uv package manager
- PostgreSQL 15+ with encryption support
- Redis 7+ for session storage and caching
- Nginx 1.20+ as reverse proxy

**Security Tools:**

- fail2ban for intrusion prevention
- OSSEC or similar HIDS
- ClamAV for malware scanning
- Lynis for security auditing

### 2. Security Prerequisites

#### SSL/TLS Certificates

```bash
# Generate production SSL certificates
# Using Let's Encrypt (recommended for most deployments)
sudo certbot certonly --nginx -d yourdomain.com -d api.yourdomain.com

# Or use commercial certificates for enterprise deployments
# Place certificates in /etc/ssl/certs/
# Private keys in /etc/ssl/private/ with 600 permissions
```

#### Firewall Configuration

```bash
# Configure UFW firewall
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow ssh
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow from 10.0.0.0/8 to any port 5432  # PostgreSQL (internal only)
sudo ufw allow from 10.0.0.0/8 to any port 6379  # Redis (internal only)
sudo ufw enable
```

#### System Hardening

```bash
#!/bin/bash
# System hardening script

# Disable unnecessary services
sudo systemctl disable bluetooth
sudo systemctl disable cups
sudo systemctl disable avahi-daemon

# Configure secure SSH
sudo sed -i 's/#PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config
sudo sed -i 's/#PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo sed -i 's/#PubkeyAuthentication yes/PubkeyAuthentication yes/' /etc/ssh/sshd_config
sudo systemctl restart ssh

# Set up automatic security updates
sudo apt install unattended-upgrades
sudo dpkg-reconfigure -plow unattended-upgrades

# Configure fail2ban
sudo apt install fail2ban
sudo cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local
sudo systemctl enable fail2ban
sudo systemctl start fail2ban
```

## Deployment Process

### 1. Environment Setup

#### Production Environment Configuration

```bash
#!/bin/bash
# Production deployment script

# Create application user
sudo useradd -m -s /bin/bash authservice
sudo usermod -aG sudo authservice

# Create application directories
sudo mkdir -p /opt/auth-service
sudo mkdir -p /var/log/auth-service
sudo mkdir -p /etc/auth-service
sudo chown -R authservice:authservice /opt/auth-service
sudo chown -R authservice:authservice /var/log/auth-service

# Install Python and uv
curl -LsSf https://astral.sh/uv/install.sh | sh
source ~/.bashrc

# Clone and setup application
cd /opt/auth-service
git clone https://github.com/yourorg/auth-service.git .
uv sync --frozen
```

#### Environment Variables

```bash
# /etc/auth-service/production.env
# Database Configuration
DATABASE_URL=postgresql://auth_user:secure_password@localhost:5432/auth_db
DATABASE_POOL_SIZE=20
DATABASE_MAX_OVERFLOW=30

# Redis Configuration
REDIS_URL=redis://localhost:6379/0
REDIS_PASSWORD=secure_redis_password

# Security Configuration
SECRET_KEY=your-256-bit-secret-key-here
JWT_PRIVATE_KEY_PATH=/etc/auth-service/keys/jwt_private.pem
JWT_PUBLIC_KEY_PATH=/etc/auth-service/keys/jwt_public.pem
ENCRYPTION_KEY_PATH=/etc/auth-service/keys/encryption.key

# API Configuration
API_HOST=0.0.0.0
API_PORT=8000
API_WORKERS=4
API_TIMEOUT=30

# Security Settings
RATE_LIMIT_ENABLED=true
THREAT_DETECTION_ENABLED=true
AUDIT_LOGGING_ENABLED=true
SECURITY_HEADERS_ENABLED=true

# External Services
EMAIL_SERVICE_URL=https://email-service.yourdomain.com
THREAT_INTELLIGENCE_API_KEY=your-threat-intel-api-key
BREACH_DATABASE_API_KEY=your-breach-db-api-key

# Monitoring
PROMETHEUS_ENABLED=true
PROMETHEUS_PORT=9090
LOG_LEVEL=INFO
SENTRY_DSN=https://your-sentry-dsn@sentry.io/project
```

### 2. Database Setup

#### PostgreSQL Configuration

```sql
-- Create database and user
CREATE DATABASE auth_db;
CREATE USER auth_user WITH ENCRYPTED PASSWORD 'secure_password';
GRANT ALL PRIVILEGES ON DATABASE auth_db TO auth_user;

-- Enable required extensions
\c auth_db;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "pg_stat_statements";

-- Configure security settings
ALTER SYSTEM SET ssl = on;
ALTER SYSTEM SET log_connections = on;
ALTER SYSTEM SET log_disconnections = on;
ALTER SYSTEM SET log_statement = 'all';
SELECT pg_reload_conf();
```

#### Database Migration

```bash
# Run database migrations
cd /opt/auth-service
uv run python -m app.database.migrate

# Verify migration success
uv run python -c "
from app.database.connection import get_db_connection
conn = get_db_connection()
print('Database connection successful')
conn.close()
"
```

### 3. Application Deployment

#### Systemd Service Configuration

```ini
# /etc/systemd/system/auth-service.service
[Unit]
Description=Custom Authentication Service
After=network.target postgresql.service redis.service
Requires=postgresql.service redis.service

[Service]
Type=exec
User=authservice
Group=authservice
WorkingDirectory=/opt/auth-service
Environment=PATH=/opt/auth-service/.venv/bin
EnvironmentFile=/etc/auth-service/production.env
ExecStart=/opt/auth-service/.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=auth-service

# Security settings
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/log/auth-service /tmp

[Install]
WantedBy=multi-user.target
```

#### Nginx Configuration

```nginx
# /etc/nginx/sites-available/auth-service
upstream auth_backend {
    server 127.0.0.1:8000;
    keepalive 32;
}

server {
    listen 80;
    server_name api.yourdomain.com;
    return 301 https://$server_name$request_uri;
}

server {
    listen 443 ssl http2;
    server_name api.yourdomain.com;

    # SSL Configuration
    ssl_certificate /etc/letsencrypt/live/api.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/api.yourdomain.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-RSA-AES256-GCM-SHA512:DHE-RSA-AES256-GCM-SHA512:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 10m;

    # Security Headers
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
    add_header X-XSS-Protection "1; mode=block" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none';" always;

    # Rate Limiting
    limit_req_zone $binary_remote_addr zone=auth_login:10m rate=5r/m;
    limit_req_zone $binary_remote_addr zone=auth_general:10m rate=100r/m;

    # Logging
    access_log /var/log/nginx/auth-service-access.log;
    error_log /var/log/nginx/auth-service-error.log;

    location /auth/login {
        limit_req zone=auth_login burst=3 nodelay;
        proxy_pass http://auth_backend;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_connect_timeout 30s;
        proxy_send_timeout 30s;
        proxy_read_timeout 30s;
    }

    location /auth/ {
        limit_req zone=auth_general burst=20 nodelay;
        proxy_pass http://auth_backend;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_connect_timeout 30s;
        proxy_send_timeout 30s;
        proxy_read_timeout 30s;
    }

    location /health {
        proxy_pass http://auth_backend;
        access_log off;
    }
}
```

#### Service Startup

```bash
# Enable and start services
sudo systemctl daemon-reload
sudo systemctl enable auth-service
sudo systemctl start auth-service

# Enable and restart nginx
sudo systemctl enable nginx
sudo systemctl restart nginx

# Verify services are running
sudo systemctl status auth-service
sudo systemctl status nginx
sudo systemctl status postgresql
sudo systemctl status redis
```

## Monitoring and Logging

### 1. Application Monitoring

#### Prometheus Configuration

```yaml
# /etc/prometheus/prometheus.yml
global:
  scrape_interval: 15s
  evaluation_interval: 15s

rule_files:
  - "auth_service_rules.yml"

scrape_configs:
  - job_name: "auth-service"
    static_configs:
      - targets: ["localhost:9090"]
    metrics_path: "/metrics"
    scrape_interval: 10s

alerting:
  alertmanagers:
    - static_configs:
        - targets:
            - alertmanager:9093
```

#### Grafana Dashboard

```json
{
  "dashboard": {
    "title": "Authentication Service Monitoring",
    "panels": [
      {
        "title": "Authentication Success Rate",
        "type": "stat",
        "targets": [
          {
            "expr": "rate(auth_login_success_total[5m]) / rate(auth_login_attempts_total[5m]) * 100"
          }
        ]
      },
      {
        "title": "Response Time",
        "type": "graph",
        "targets": [
          {
            "expr": "histogram_quantile(0.95, rate(auth_request_duration_seconds_bucket[5m]))"
          }
        ]
      },
      {
        "title": "Failed Login Attempts",
        "type": "graph",
        "targets": [
          {
            "expr": "rate(auth_login_failed_total[5m])"
          }
        ]
      },
      {
        "title": "Active Sessions",
        "type": "stat",
        "targets": [
          {
            "expr": "auth_active_sessions_total"
          }
        ]
      }
    ]
  }
}
```

### 2. Security Monitoring

#### SIEM Integration

```python
# Security event forwarding to SIEM
import json
import requests
from datetime import datetime

class SIEMForwarder:
    def __init__(self, siem_endpoint, api_key):
        self.siem_endpoint = siem_endpoint
        self.api_key = api_key

    def forward_security_event(self, event_data):
        """Forward security events to SIEM system."""

        siem_event = {
            'timestamp': datetime.utcnow().isoformat(),
            'source': 'auth-service',
            'event_type': event_data.get('event_type'),
            'severity': event_data.get('severity'),
            'user_id': event_data.get('user_id'),
            'ip_address': event_data.get('ip_address'),
            'user_agent': event_data.get('user_agent'),
            'details': event_data.get('details'),
            'threat_indicators': event_data.get('threat_indicators', [])
        }

        headers = {
            'Authorization': f'Bearer {self.api_key}',
            'Content-Type': 'application/json'
        }

        try:
            response = requests.post(
                self.siem_endpoint,
                json=siem_event,
                headers=headers,
                timeout=10
            )
            response.raise_for_status()
        except Exception as e:
            # Log error but don't fail the main operation
            print(f"Failed to forward event to SIEM: {e}")
```

### 3. Log Management

#### Centralized Logging Configuration

```yaml
# /etc/rsyslog.d/auth-service.conf
# Forward auth service logs to centralized logging
$ModLoad imfile
$InputFileName /var/log/auth-service/app.log
$InputFileTag auth-service:
$InputFileStateFile stat-auth-service
$InputFileSeverity info
$InputFileFacility local0
$InputRunFileMonitor

# Forward to log aggregation service
*.* @@logserver.yourdomain.com:514
```

#### Log Rotation

```bash
# /etc/logrotate.d/auth-service
/var/log/auth-service/*.log {
    daily
    missingok
    rotate 30
    compress
    delaycompress
    notifempty
    create 644 authservice authservice
    postrotate
        systemctl reload auth-service
    endscript
}
```

## Maintenance Procedures

### 1. Regular Maintenance Tasks

#### Daily Maintenance Script

```bash
#!/bin/bash
# /opt/auth-service/scripts/daily_maintenance.sh

LOG_FILE="/var/log/auth-service/maintenance.log"
DATE=$(date '+%Y-%m-%d %H:%M:%S')

echo "[$DATE] Starting daily maintenance" >> $LOG_FILE

# Check service health
systemctl is-active --quiet auth-service
if [ $? -ne 0 ]; then
    echo "[$DATE] ERROR: Auth service is not running" >> $LOG_FILE
    systemctl restart auth-service
fi

# Check database connectivity
cd /opt/auth-service
uv run python -c "
from app.database.connection import get_db_connection
try:
    conn = get_db_connection()
    conn.close()
    print('Database connection: OK')
except Exception as e:
    print(f'Database connection: FAILED - {e}')
    exit(1)
" >> $LOG_FILE 2>&1

# Check Redis connectivity
redis-cli ping > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[$DATE] ERROR: Redis is not responding" >> $LOG_FILE
    systemctl restart redis
fi

# Clean up expired sessions
uv run python -c "
from app.services.session_manager import SessionManager
sm = SessionManager()
cleaned = sm.cleanup_expired_sessions()
print(f'Cleaned up {cleaned} expired sessions')
" >> $LOG_FILE 2>&1

# Update threat intelligence feeds
uv run python -c "
from app.services.threat_detector import ThreatDetector
td = ThreatDetector()
td.update_threat_intelligence()
print('Threat intelligence updated')
" >> $LOG_FILE 2>&1

# Generate daily security report
uv run python -c "
from app.monitoring.security_reporter import SecurityReporter
sr = SecurityReporter()
report = sr.generate_daily_report()
print(f'Security report generated: {report}')
" >> $LOG_FILE 2>&1

echo "[$DATE] Daily maintenance completed" >> $LOG_FILE
```

#### Weekly Maintenance Script

```bash
#!/bin/bash
# /opt/auth-service/scripts/weekly_maintenance.sh

LOG_FILE="/var/log/auth-service/maintenance.log"
DATE=$(date '+%Y-%m-%d %H:%M:%S')

echo "[$DATE] Starting weekly maintenance" >> $LOG_FILE

# Update system packages
sudo apt update && sudo apt upgrade -y >> $LOG_FILE 2>&1

# Update Python dependencies
cd /opt/auth-service
uv sync --upgrade >> $LOG_FILE 2>&1

# Run security audit
uv run python -c "
from app.security.audit import SecurityAuditor
sa = SecurityAuditor()
results = sa.run_weekly_audit()
print(f'Security audit completed: {results}')
" >> $LOG_FILE 2>&1

# Optimize database
sudo -u postgres psql -d auth_db -c "VACUUM ANALYZE;" >> $LOG_FILE 2>&1

# Rotate JWT keys if needed
uv run python -c "
from app.services.key_manager import KeyManager
km = KeyManager()
if km.should_rotate_jwt_keys():
    km.rotate_jwt_keys()
    print('JWT keys rotated')
else:
    print('JWT key rotation not needed')
" >> $LOG_FILE 2>&1

# Generate weekly security report
uv run python -c "
from app.monitoring.security_reporter import SecurityReporter
sr = SecurityReporter()
report = sr.generate_weekly_report()
print(f'Weekly security report generated: {report}')
" >> $LOG_FILE 2>&1

echo "[$DATE] Weekly maintenance completed" >> $LOG_FILE
```

### 2. Security Updates

#### Security Update Process

```bash
#!/bin/bash
# /opt/auth-service/scripts/security_update.sh

# Security update deployment script
set -e

BACKUP_DIR="/opt/auth-service/backups/$(date +%Y%m%d_%H%M%S)"
LOG_FILE="/var/log/auth-service/security_updates.log"

echo "Starting security update process..." | tee -a $LOG_FILE

# Create backup
mkdir -p $BACKUP_DIR
cp -r /opt/auth-service $BACKUP_DIR/
pg_dump auth_db > $BACKUP_DIR/database_backup.sql

# Stop services
systemctl stop auth-service
systemctl stop nginx

# Update system packages
apt update && apt upgrade -y

# Update application dependencies
cd /opt/auth-service
uv sync --upgrade

# Run database migrations if needed
uv run python -m app.database.migrate

# Update security configurations
uv run python -c "
from app.security.config_updater import SecurityConfigUpdater
scu = SecurityConfigUpdater()
scu.apply_security_updates()
"

# Restart services
systemctl start auth-service
systemctl start nginx

# Verify services are healthy
sleep 10
curl -f http://localhost:8000/health || exit 1

echo "Security update completed successfully" | tee -a $LOG_FILE
```

### 3. Backup and Recovery

#### Automated Backup Script

```bash
#!/bin/bash
# /opt/auth-service/scripts/backup.sh

BACKUP_BASE="/opt/backups/auth-service"
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_DIR="$BACKUP_BASE/$DATE"

mkdir -p $BACKUP_DIR

# Database backup
pg_dump -h localhost -U auth_user auth_db | gzip > $BACKUP_DIR/database.sql.gz

# Application backup
tar -czf $BACKUP_DIR/application.tar.gz -C /opt auth-service

# Configuration backup
tar -czf $BACKUP_DIR/config.tar.gz -C /etc auth-service

# Keys backup (encrypted)
tar -czf - -C /etc/auth-service keys | gpg --cipher-algo AES256 --compress-algo 1 --symmetric --output $BACKUP_DIR/keys.tar.gz.gpg

# Log backup
tar -czf $BACKUP_DIR/logs.tar.gz -C /var/log auth-service

# Upload to remote storage (example with AWS S3)
aws s3 sync $BACKUP_DIR s3://your-backup-bucket/auth-service/$DATE/

# Clean up old local backups (keep 7 days)
find $BACKUP_BASE -type d -mtime +7 -exec rm -rf {} +

echo "Backup completed: $BACKUP_DIR"
```

#### Recovery Procedures

```bash
#!/bin/bash
# /opt/auth-service/scripts/recovery.sh

BACKUP_DATE=$1
if [ -z "$BACKUP_DATE" ]; then
    echo "Usage: $0 <backup_date>"
    echo "Available backups:"
    ls -la /opt/backups/auth-service/
    exit 1
fi

BACKUP_DIR="/opt/backups/auth-service/$BACKUP_DATE"

if [ ! -d "$BACKUP_DIR" ]; then
    echo "Backup directory not found: $BACKUP_DIR"
    exit 1
fi

echo "Starting recovery from backup: $BACKUP_DATE"

# Stop services
systemctl stop auth-service
systemctl stop nginx

# Restore database
gunzip -c $BACKUP_DIR/database.sql.gz | psql -h localhost -U auth_user auth_db

# Restore application
rm -rf /opt/auth-service
tar -xzf $BACKUP_DIR/application.tar.gz -C /opt/

# Restore configuration
tar -xzf $BACKUP_DIR/config.tar.gz -C /etc/

# Restore keys (requires passphrase)
gpg --decrypt $BACKUP_DIR/keys.tar.gz.gpg | tar -xzf - -C /etc/auth-service/

# Set permissions
chown -R authservice:authservice /opt/auth-service
chmod 600 /etc/auth-service/keys/*

# Start services
systemctl start auth-service
systemctl start nginx

# Verify recovery
sleep 10
curl -f http://localhost:8000/health

echo "Recovery completed successfully"
```

## Performance Optimization

### 1. Database Optimization

#### PostgreSQL Tuning

```sql
-- Performance optimization settings
ALTER SYSTEM SET shared_buffers = '256MB';
ALTER SYSTEM SET effective_cache_size = '1GB';
ALTER SYSTEM SET maintenance_work_mem = '64MB';
ALTER SYSTEM SET checkpoint_completion_target = 0.9;
ALTER SYSTEM SET wal_buffers = '16MB';
ALTER SYSTEM SET default_statistics_target = 100;
ALTER SYSTEM SET random_page_cost = 1.1;
ALTER SYSTEM SET effective_io_concurrency = 200;

-- Reload configuration
SELECT pg_reload_conf();

-- Create performance monitoring views
CREATE OR REPLACE VIEW auth_performance_stats AS
SELECT
    schemaname,
    tablename,
    attname,
    n_distinct,
    correlation
FROM pg_stats
WHERE schemaname = 'public';
```

#### Index Optimization

```sql
-- Monitor index usage
SELECT
    schemaname,
    tablename,
    indexname,
    idx_scan,
    idx_tup_read,
    idx_tup_fetch
FROM pg_stat_user_indexes
ORDER BY idx_scan DESC;

-- Create additional performance indexes
CREATE INDEX CONCURRENTLY idx_user_sessions_performance
ON user_sessions (user_id, expires_at, is_active)
WHERE is_active = true;

CREATE INDEX CONCURRENTLY idx_auth_audit_log_performance
ON auth_audit_log (created_at, event_type, severity)
WHERE severity IN ('high', 'critical');
```

### 2. Application Performance

#### Connection Pooling

```python
# Database connection pool configuration
from sqlalchemy import create_engine
from sqlalchemy.pool import QueuePool

engine = create_engine(
    DATABASE_URL,
    poolclass=QueuePool,
    pool_size=20,
    max_overflow=30,
    pool_pre_ping=True,
    pool_recycle=3600,
    echo=False
)
```

#### Caching Strategy

```python
# Redis caching configuration
import redis
from functools import wraps

redis_client = redis.Redis(
    host='localhost',
    port=6379,
    db=0,
    password='secure_redis_password',
    socket_connect_timeout=5,
    socket_timeout=5,
    retry_on_timeout=True,
    health_check_interval=30
)

def cache_result(expiration=300):
    """Decorator for caching function results."""
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            cache_key = f"{func.__name__}:{hash(str(args) + str(kwargs))}"

            # Try to get from cache
            cached_result = redis_client.get(cache_key)
            if cached_result:
                return json.loads(cached_result)

            # Execute function and cache result
            result = func(*args, **kwargs)
            redis_client.setex(
                cache_key,
                expiration,
                json.dumps(result, default=str)
            )

            return result
        return wrapper
    return decorator
```

## Troubleshooting

### 1. Common Issues

#### Service Won't Start

```bash
# Check service status
systemctl status auth-service

# Check logs
journalctl -u auth-service -f

# Common fixes:
# 1. Check environment variables
cat /etc/auth-service/production.env

# 2. Check database connectivity
sudo -u authservice psql -h localhost -U auth_user auth_db -c "SELECT 1;"

# 3. Check file permissions
ls -la /opt/auth-service/
ls -la /etc/auth-service/keys/

# 4. Check port availability
netstat -tlnp | grep :8000
```

#### High Response Times

```bash
# Check system resources
top
iostat -x 1
free -h

# Check database performance
sudo -u postgres psql -d auth_db -c "
SELECT query, mean_time, calls, total_time
FROM pg_stat_statements
ORDER BY mean_time DESC
LIMIT 10;
"

# Check Redis performance
redis-cli info stats
redis-cli slowlog get 10
```

#### Authentication Failures

```bash
# Check authentication logs
grep "authentication_failed" /var/log/auth-service/app.log | tail -20

# Check rate limiting
redis-cli keys "*rate_limit*"

# Check threat detection
grep "threat_detected" /var/log/auth-service/security.log | tail -10
```

### 2. Emergency Procedures

#### Service Recovery

```bash
#!/bin/bash
# Emergency service recovery script

echo "Starting emergency recovery..."

# Stop all services
systemctl stop auth-service nginx

# Check and fix database issues
sudo -u postgres pg_ctl restart -D /var/lib/postgresql/data

# Clear Redis cache if corrupted
redis-cli flushall

# Restart services with health checks
systemctl start auth-service
sleep 10

if curl -f http://localhost:8000/health; then
    systemctl start nginx
    echo "Recovery successful"
else
    echo "Recovery failed - manual intervention required"
    exit 1
fi
```

## Security Compliance

### 1. Compliance Monitoring

#### Automated Compliance Checks

```python
# Compliance monitoring script
import subprocess
import json
from datetime import datetime

class ComplianceMonitor:
    def __init__(self):
        self.checks = []

    def run_security_audit(self):
        """Run comprehensive security audit."""

        results = {
            'timestamp': datetime.utcnow().isoformat(),
            'checks': []
        }

        # SSL/TLS configuration check
        ssl_check = self.check_ssl_configuration()
        results['checks'].append(ssl_check)

        # Database security check
        db_check = self.check_database_security()
        results['checks'].append(db_check)

        # File permissions check
        perm_check = self.check_file_permissions()
        results['checks'].append(perm_check)

        # Service configuration check
        service_check = self.check_service_configuration()
        results['checks'].append(service_check)

        return results

    def check_ssl_configuration(self):
        """Check SSL/TLS configuration compliance."""
        try:
            result = subprocess.run([
                'testssl.sh', '--quiet', '--jsonfile-pretty', '/tmp/ssl_check.json',
                'https://api.yourdomain.com'
            ], capture_output=True, text=True)

            with open('/tmp/ssl_check.json', 'r') as f:
                ssl_data = json.load(f)

            return {
                'check': 'ssl_configuration',
                'status': 'pass' if result.returncode == 0 else 'fail',
                'details': ssl_data
            }
        except Exception as e:
            return {
                'check': 'ssl_configuration',
                'status': 'error',
                'error': str(e)
            }
```

### 2. Audit Reporting

#### Compliance Report Generation

```python
class ComplianceReporter:
    def __init__(self):
        self.standards = ['OWASP_ASVS', 'NIST_CSF', 'ISO_27001']

    def generate_compliance_report(self, standard):
        """Generate compliance report for specified standard."""

        if standard == 'OWASP_ASVS':
            return self.generate_owasp_asvs_report()
        elif standard == 'NIST_CSF':
            return self.generate_nist_csf_report()
        elif standard == 'ISO_27001':
            return self.generate_iso_27001_report()

    def generate_owasp_asvs_report(self):
        """Generate OWASP ASVS Level 3 compliance report."""

        controls = {
            'V1_Architecture': self.check_architecture_controls(),
            'V2_Authentication': self.check_authentication_controls(),
            'V3_Session_Management': self.check_session_controls(),
            'V4_Access_Control': self.check_access_controls(),
            'V7_Error_Handling': self.check_error_handling_controls(),
            'V8_Data_Protection': self.check_data_protection_controls(),
            'V9_Communications': self.check_communications_controls(),
            'V10_Malicious_Code': self.check_malicious_code_controls(),
            'V11_Business_Logic': self.check_business_logic_controls(),
            'V12_Files_Resources': self.check_files_resources_controls(),
            'V13_API': self.check_api_controls(),
            'V14_Configuration': self.check_configuration_controls()
        }

        return {
            'standard': 'OWASP_ASVS_Level_3',
            'timestamp': datetime.utcnow().isoformat(),
            'controls': controls,
            'overall_compliance': self.calculate_compliance_score(controls)
        }
```

## Contact Information

### Support Contacts

- **Technical Support**: support@yourdomain.com
- **Security Team**: security@yourdomain.com
- **Emergency Response**: emergency@yourdomain.com
- **DevOps Team**: devops@yourdomain.com

### Vendor Contacts

- **Database Support**: PostgreSQL Professional Services
- **Security Consulting**: Security Firm Contact
- **Infrastructure Support**: Cloud Provider Support
- **Monitoring Support**: Monitoring Vendor Support

---

**Document Version**: 1.0  
**Last Updated**: January 2024  
**Next Review**: April 2024  
**Maintained By**: DevOps and Security Teams
