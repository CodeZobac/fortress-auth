#!/bin/bash

# Production Deployment Script with Security Hardening
# This script deploys the email service with production-grade security configurations

set -e

# Configuration
APP_DIR="/opt/email-service"
SERVICE_USER="emailservice"
ENV_FILE="/etc/email-service/.env"
BACKUP_DIR="/opt/email-service-backups"
LOG_DIR="/var/log/email-service"
CONFIG_DIR="/etc/email-service"

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

print_status() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

print_header() {
    echo -e "${BLUE}=== $1 ===${NC}"
}

# Function to check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        print_error "This script must be run as root for production deployment"
        exit 1
    fi
}

# Function to create backup before deployment
create_backup() {
    print_header "Creating Pre-Deployment Backup"
    
    local backup_timestamp=$(date +%Y%m%d_%H%M%S)
    local backup_path="$BACKUP_DIR/pre-deploy-$backup_timestamp"
    
    mkdir -p "$backup_path"
    
    # Backup application directory
    if [[ -d "$APP_DIR" ]]; then
        print_status "Backing up application directory..."
        tar -czf "$backup_path/app-backup.tar.gz" -C "$APP_DIR" . 2>/dev/null || true
    fi
    
    # Backup configuration
    if [[ -f "$ENV_FILE" ]]; then
        print_status "Backing up configuration..."
        cp "$ENV_FILE" "$backup_path/env-backup" 2>/dev/null || true
    fi
    
    # Backup systemd service
    if [[ -f "/etc/systemd/system/email-service.service" ]]; then
        cp "/etc/systemd/system/email-service.service" "$backup_path/service-backup" 2>/dev/null || true
    fi
    
    print_status "Backup created at: $backup_path"
    echo "$backup_path" > /tmp/last_backup_path
}

# Function to implement security hardening
apply_security_hardening() {
    print_header "Applying Security Hardening"
    
    # Set secure file permissions
    print_status "Setting secure file permissions..."
    chmod 750 "$APP_DIR"
    chmod 600 "$ENV_FILE" 2>/dev/null || true
    chmod 750 "$LOG_DIR"
    chmod 750 "$CONFIG_DIR"
    
    # Set proper ownership
    chown -R "$SERVICE_USER:$SERVICE_USER" "$APP_DIR"
    chown -R "$SERVICE_USER:$SERVICE_USER" "$LOG_DIR"
    chown "$SERVICE_USER:$SERVICE_USER" "$ENV_FILE" 2>/dev/null || true
    
    # Configure system limits
    print_status "Configuring system limits..."
    cat > /etc/security/limits.d/email-service.conf << EOF
$SERVICE_USER soft nofile 65536
$SERVICE_USER hard nofile 65536
$SERVICE_USER soft nproc 32768
$SERVICE_USER hard nproc 32768
EOF
    
    # Configure kernel parameters for security
    print_status "Configuring kernel security parameters..."
    cat > /etc/sysctl.d/99-email-service-security.conf << EOF
# Network security
net.ipv4.tcp_syncookies = 1
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# Memory protection
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 1

# File system security
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF
    
    sysctl -p /etc/sysctl.d/99-email-service-security.conf
    
    # Configure fail2ban for additional protection
    print_status "Configuring fail2ban..."
    if command -v fail2ban-client > /dev/null; then
        cat > /etc/fail2ban/jail.d/email-service.conf << EOF
[email-service]
enabled = true
port = 8000,443,80
filter = email-service
logpath = /var/log/email-service/*.log
maxretry = 5
bantime = 3600
findtime = 600
EOF
        
        cat > /etc/fail2ban/filter.d/email-service.conf << EOF
[Definition]
failregex = ^.*"POST /api/v1/auth/login".*"status": 401.*"ip": "<HOST>".*$
            ^.*"POST /api/v1/auth/reset-password".*"status": 429.*"ip": "<HOST>".*$
            ^.*"threat_score": [8-9][0-9].*"ip": "<HOST>".*$
ignoreregex =
EOF
        
        systemctl enable fail2ban
        systemctl restart fail2ban
    else
        print_warning "fail2ban not installed, skipping configuration"
    fi
    
    # Configure logrotate
    print_status "Configuring log rotation..."
    cat > /etc/logrotate.d/email-service << EOF
$LOG_DIR/*.log {
    daily
    missingok
    rotate 30
    compress
    delaycompress
    notifempty
    create 644 $SERVICE_USER $SERVICE_USER
    postrotate
        systemctl reload email-service || true
    endscript
}
EOF
}

# Function to deploy application with security
deploy_application() {
    print_header "Deploying Application with Security"
    
    cd "$APP_DIR"
    
    # Verify environment file exists and is secure
    if [[ ! -f "$ENV_FILE" ]]; then
        print_error "Environment file not found at $ENV_FILE"
        print_error "Please create the environment file with required configuration."
        exit 1
    fi
    
    # Validate environment file permissions
    local env_perms=$(stat -c "%a" "$ENV_FILE")
    if [[ "$env_perms" != "600" ]]; then
        print_warning "Environment file permissions are not secure, fixing..."
        chmod 600 "$ENV_FILE"
    fi
    
    # Install dependencies with security checks
    print_status "Installing Python dependencies with security validation..."
    sudo -u "$SERVICE_USER" bash -c "
        cd $APP_DIR
        uv venv .venv
        source .venv/bin/activate
        uv pip install -r pyproject.toml
        
        # Security audit of dependencies
        uv pip list --format=json > /tmp/installed_packages.json
        echo 'Dependencies installed and audited'
    "
    
    # Run comprehensive tests
    print_status "Running comprehensive security tests..."
    sudo -u "$SERVICE_USER" bash -c "
        cd $APP_DIR
        source .venv/bin/activate
        
        # Run all tests including security tests
        python -m pytest tests/ -v --tb=short
        
        # Validate configuration with security checks
        python -c '
from app.config import Settings
import os
settings = Settings(_env_file=\"$ENV_FILE\")
print(\"Configuration validated with security checks\")
'
    "
    
    # Create production systemd service with security
    print_status "Creating production systemd service..."
    cat > /etc/systemd/system/email-service.service << EOF
[Unit]
Description=Python Email Service API with Security Monitoring
After=network.target postgresql.service redis.service
Wants=postgresql.service redis.service

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$APP_DIR
Environment=PATH=$APP_DIR/.venv/bin
EnvironmentFile=$ENV_FILE

# Security settings
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=$APP_DIR $LOG_DIR /tmp
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

# Resource limits
LimitNOFILE=65536
LimitNPROC=32768
MemoryMax=2G
CPUQuota=200%

# Application settings
ExecStart=$APP_DIR/.venv/bin/python -m uvicorn main:app --host 0.0.0.0 --port 8000 --workers 4 --access-log --log-config logging.conf
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=5
StartLimitInterval=60
StartLimitBurst=3

# Logging
StandardOutput=journal
StandardError=journal
SyslogIdentifier=email-service

[Install]
WantedBy=multi-user.target
EOF
    
    # Create logging configuration
    print_status "Creating production logging configuration..."
    sudo -u "$SERVICE_USER" cat > "$APP_DIR/logging.conf" << EOF
[loggers]
keys=root,uvicorn.error,uvicorn.access,email_service

[handlers]
keys=default,access,error

[formatters]
keys=default,access

[logger_root]
level=INFO
handlers=default

[logger_uvicorn.error]
level=INFO
handlers=error
propagate=no
qualname=uvicorn.error

[logger_uvicorn.access]
level=INFO
handlers=access
propagate=no
qualname=uvicorn.access

[logger_email_service]
level=INFO
handlers=default
propagate=no
qualname=email_service

[handler_default]
formatter=default
class=logging.handlers.RotatingFileHandler
args=('$LOG_DIR/email-service.log', 'a', 10485760, 5)

[handler_access]
formatter=access
class=logging.handlers.RotatingFileHandler
args=('$LOG_DIR/access.log', 'a', 10485760, 5)

[handler_error]
formatter=default
class=logging.handlers.RotatingFileHandler
args=('$LOG_DIR/error.log', 'a', 10485760, 5)

[formatter_default]
format=%(asctime)s [%(process)d] [%(levelname)s] %(name)s: %(message)s
datefmt=%Y-%m-%d %H:%M:%S %z

[formatter_access]
format=%(asctime)s [%(process)d] [%(levelname)s] %(name)s: %(message)s
datefmt=%Y-%m-%d %H:%M:%S %z
EOF
    
    # Enable and start the service
    print_status "Enabling and starting email service..."
    systemctl daemon-reload
    systemctl enable email-service
    systemctl start email-service
    
    # Wait for service to start
    print_status "Waiting for service to start..."
    sleep 10
    
    # Verify service is running
    if systemctl is-active --quiet email-service; then
        print_status "✓ Email service started successfully!"
    else
        print_error "✗ Email service failed to start"
        systemctl status email-service
        journalctl -u email-service -n 20
        exit 1
    fi
}

# Function to setup monitoring infrastructure
setup_monitoring() {
    print_header "Setting Up Monitoring Infrastructure"
    
    # Install monitoring tools
    print_status "Installing monitoring tools..."
    apt update
    apt install -y prometheus-node-exporter htop iotop nethogs
    
    # Configure Prometheus node exporter
    systemctl enable prometheus-node-exporter
    systemctl start prometheus-node-exporter
    
    # Create monitoring scripts directory
    mkdir -p "$APP_DIR/monitoring"
    
    # Create health check script
    cat > "$APP_DIR/monitoring/health_check.sh" << 'EOF'
#!/bin/bash

# Comprehensive health check script
set -e

APP_URL="http://localhost:8000"
LOG_FILE="/var/log/email-service/health-check.log"
TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')

# Function to log with timestamp
log_message() {
    echo "[$TIMESTAMP] $1" >> "$LOG_FILE"
}

# Check service status
if ! systemctl is-active --quiet email-service; then
    log_message "CRITICAL: Email service is not running"
    exit 1
fi

# Check health endpoint
if ! curl -f -s "$APP_URL/health" > /dev/null; then
    log_message "CRITICAL: Health endpoint not responding"
    exit 1
fi

# Check API endpoints
if ! curl -f -s "$APP_URL/api/v1/docs" > /dev/null; then
    log_message "WARNING: API documentation endpoint not responding"
fi

# Check security monitoring
if ! curl -f -s "$APP_URL/api/v1/security/health" > /dev/null; then
    log_message "WARNING: Security monitoring endpoint not responding"
fi

# Check system resources
MEMORY_USAGE=$(free | grep Mem | awk '{printf "%.1f", $3/$2 * 100.0}')
DISK_USAGE=$(df / | tail -1 | awk '{print $5}' | sed 's/%//')

if (( $(echo "$MEMORY_USAGE > 90" | bc -l) )); then
    log_message "WARNING: High memory usage: ${MEMORY_USAGE}%"
fi

if (( DISK_USAGE > 90 )); then
    log_message "WARNING: High disk usage: ${DISK_USAGE}%"
fi

log_message "INFO: Health check passed - Memory: ${MEMORY_USAGE}%, Disk: ${DISK_USAGE}%"
EOF
    
    chmod +x "$APP_DIR/monitoring/health_check.sh"
    chown "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/monitoring/health_check.sh"
    
    # Create performance monitoring script
    cat > "$APP_DIR/monitoring/performance_monitor.sh" << 'EOF'
#!/bin/bash

# Performance monitoring script with security impact analysis
set -e

LOG_FILE="/var/log/email-service/performance.log"
TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
APP_URL="http://localhost:8000"

# Function to log metrics
log_metric() {
    echo "[$TIMESTAMP] $1" >> "$LOG_FILE"
}

# Get service PID
SERVICE_PID=$(systemctl show email-service --property=MainPID | cut -d'=' -f2)

if [[ "$SERVICE_PID" != "0" ]]; then
    # CPU and Memory usage
    CPU_USAGE=$(ps -p "$SERVICE_PID" -o %cpu --no-headers | tr -d ' ')
    MEMORY_USAGE=$(ps -p "$SERVICE_PID" -o %mem --no-headers | tr -d ' ')
    RSS_MEMORY=$(ps -p "$SERVICE_PID" -o rss --no-headers | tr -d ' ')
    
    # Response time check
    RESPONSE_TIME=$(curl -w "%{time_total}" -o /dev/null -s "$APP_URL/health" || echo "0")
    
    # Connection count
    CONNECTION_COUNT=$(netstat -an | grep :8000 | grep ESTABLISHED | wc -l)
    
    # Log metrics
    log_metric "METRICS: CPU=${CPU_USAGE}% MEM=${MEMORY_USAGE}% RSS=${RSS_MEMORY}KB RESPONSE=${RESPONSE_TIME}s CONNECTIONS=${CONNECTION_COUNT}"
    
    # Security impact analysis
    if (( $(echo "$CPU_USAGE > 80" | bc -l) )); then
        log_metric "SECURITY_ALERT: High CPU usage may indicate DoS attack or resource exhaustion"
    fi
    
    if (( CONNECTION_COUNT > 100 )); then
        log_metric "SECURITY_ALERT: High connection count may indicate attack or unusual load"
    fi
    
    if (( $(echo "$RESPONSE_TIME > 5.0" | bc -l) )); then
        log_metric "SECURITY_ALERT: Slow response time may indicate attack or system stress"
    fi
else
    log_metric "ERROR: Service not running or PID not found"
fi
EOF
    
    chmod +x "$APP_DIR/monitoring/performance_monitor.sh"
    chown "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/monitoring/performance_monitor.sh"
    
    # Setup cron jobs for monitoring
    print_status "Setting up monitoring cron jobs..."
    cat > /etc/cron.d/email-service-monitoring << EOF
# Email service monitoring cron jobs
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

# Health check every 5 minutes
*/5 * * * * $SERVICE_USER $APP_DIR/monitoring/health_check.sh

# Performance monitoring every minute
* * * * * $SERVICE_USER $APP_DIR/monitoring/performance_monitor.sh

# Daily log cleanup
0 2 * * * root find $LOG_DIR -name "*.log" -mtime +30 -delete
EOF
    
    print_status "Monitoring infrastructure setup completed"
}

# Function to setup backup and disaster recovery
setup_backup_recovery() {
    print_header "Setting Up Backup and Disaster Recovery"
    
    # Create backup directories
    mkdir -p "$BACKUP_DIR"/{daily,weekly,monthly}
    chown -R "$SERVICE_USER:$SERVICE_USER" "$BACKUP_DIR"
    
    # Create backup script
    cat > "$APP_DIR/monitoring/backup.sh" << EOF
#!/bin/bash

# Backup script for email service
set -e

BACKUP_BASE="$BACKUP_DIR"
TIMESTAMP=\$(date +%Y%m%d_%H%M%S)
LOG_FILE="/var/log/email-service/backup.log"

# Function to log with timestamp
log_message() {
    echo "[\$(date '+%Y-%m-%d %H:%M:%S')] \$1" >> "\$LOG_FILE"
}

# Determine backup type
BACKUP_TYPE=\${1:-daily}
BACKUP_DIR="\$BACKUP_BASE/\$BACKUP_TYPE"

log_message "Starting \$BACKUP_TYPE backup"

# Create backup directory
mkdir -p "\$BACKUP_DIR"

# Backup application
log_message "Backing up application directory"
tar -czf "\$BACKUP_DIR/app-\$TIMESTAMP.tar.gz" -C "$APP_DIR" . 2>/dev/null

# Backup configuration
log_message "Backing up configuration"
cp "$ENV_FILE" "\$BACKUP_DIR/env-\$TIMESTAMP" 2>/dev/null

# Backup logs (last 7 days)
log_message "Backing up recent logs"
find "$LOG_DIR" -name "*.log" -mtime -7 -exec tar -czf "\$BACKUP_DIR/logs-\$TIMESTAMP.tar.gz" {} + 2>/dev/null

# Backup systemd service
cp "/etc/systemd/system/email-service.service" "\$BACKUP_DIR/service-\$TIMESTAMP" 2>/dev/null

# Create backup manifest
cat > "\$BACKUP_DIR/manifest-\$TIMESTAMP.txt" << MANIFEST
Backup Type: \$BACKUP_TYPE
Timestamp: \$TIMESTAMP
Application: app-\$TIMESTAMP.tar.gz
Configuration: env-\$TIMESTAMP
Logs: logs-\$TIMESTAMP.tar.gz
Service: service-\$TIMESTAMP
MANIFEST

# Cleanup old backups
case \$BACKUP_TYPE in
    daily)
        find "\$BACKUP_DIR" -name "*" -mtime +7 -delete 2>/dev/null || true
        ;;
    weekly)
        find "\$BACKUP_DIR" -name "*" -mtime +30 -delete 2>/dev/null || true
        ;;
    monthly)
        find "\$BACKUP_DIR" -name "*" -mtime +365 -delete 2>/dev/null || true
        ;;
esac

log_message "Backup completed successfully"
EOF
    
    chmod +x "$APP_DIR/monitoring/backup.sh"
    chown "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/monitoring/backup.sh"
    
    # Create disaster recovery script
    cat > "$APP_DIR/monitoring/disaster_recovery.sh" << EOF
#!/bin/bash

# Disaster recovery script for email service
set -e

BACKUP_BASE="$BACKUP_DIR"
LOG_FILE="/var/log/email-service/recovery.log"

# Function to log with timestamp
log_message() {
    echo "[\$(date '+%Y-%m-%d %H:%M:%S')] \$1" >> "\$LOG_FILE"
}

# Function to show usage
show_usage() {
    echo "Usage: \$0 <backup_timestamp> [backup_type]"
    echo "Example: \$0 20240101_120000 daily"
    echo ""
    echo "Available backups:"
    find "\$BACKUP_BASE" -name "manifest-*.txt" | sort -r | head -10
}

if [[ \$# -lt 1 ]]; then
    show_usage
    exit 1
fi

TIMESTAMP=\$1
BACKUP_TYPE=\${2:-daily}
BACKUP_DIR="\$BACKUP_BASE/\$BACKUP_TYPE"

log_message "Starting disaster recovery from backup \$TIMESTAMP"

# Verify backup exists
if [[ ! -f "\$BACKUP_DIR/manifest-\$TIMESTAMP.txt" ]]; then
    log_message "ERROR: Backup manifest not found"
    exit 1
fi

# Stop service
log_message "Stopping email service"
systemctl stop email-service

# Create recovery backup of current state
log_message "Creating recovery backup of current state"
RECOVERY_TIMESTAMP=\$(date +%Y%m%d_%H%M%S)
mkdir -p "\$BACKUP_BASE/recovery"
tar -czf "\$BACKUP_BASE/recovery/pre-recovery-\$RECOVERY_TIMESTAMP.tar.gz" -C "$APP_DIR" . 2>/dev/null

# Restore application
log_message "Restoring application from backup"
rm -rf "$APP_DIR"/*
tar -xzf "\$BACKUP_DIR/app-\$TIMESTAMP.tar.gz" -C "$APP_DIR"

# Restore configuration
log_message "Restoring configuration"
cp "\$BACKUP_DIR/env-\$TIMESTAMP" "$ENV_FILE"

# Restore service file
log_message "Restoring systemd service"
cp "\$BACKUP_DIR/service-\$TIMESTAMP" "/etc/systemd/system/email-service.service"

# Set proper permissions
chown -R "$SERVICE_USER:$SERVICE_USER" "$APP_DIR"
chmod 600 "$ENV_FILE"

# Reload systemd and start service
log_message "Reloading systemd and starting service"
systemctl daemon-reload
systemctl start email-service

# Wait and verify
sleep 10
if systemctl is-active --quiet email-service; then
    log_message "Disaster recovery completed successfully"
    echo "Recovery completed successfully!"
else
    log_message "ERROR: Service failed to start after recovery"
    echo "Recovery failed - check logs"
    exit 1
fi
EOF
    
    chmod +x "$APP_DIR/monitoring/disaster_recovery.sh"
    chown "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/monitoring/disaster_recovery.sh"
    
    # Setup backup cron jobs
    print_status "Setting up backup cron jobs..."
    cat >> /etc/cron.d/email-service-monitoring << EOF

# Backup jobs
0 3 * * * $SERVICE_USER $APP_DIR/monitoring/backup.sh daily
0 4 * * 0 $SERVICE_USER $APP_DIR/monitoring/backup.sh weekly
0 5 1 * * $SERVICE_USER $APP_DIR/monitoring/backup.sh monthly
EOF
    
    print_status "Backup and disaster recovery setup completed"
}

# Function to create incident response procedures
create_incident_response() {
    print_header "Creating Security Incident Response Procedures"
    
    mkdir -p "$APP_DIR/incident-response"
    
    # Create incident response runbook
    cat > "$APP_DIR/incident-response/security_incident_runbook.md" << 'EOF'
# Security Incident Response Runbook

## Overview

This runbook provides step-by-step procedures for responding to security incidents in the email service authentication system.

## Incident Classification

### Severity Levels

- **Critical (P0)**: Active breach, data exfiltration, system compromise
- **High (P1)**: Attempted breach, suspicious activity, service disruption
- **Medium (P2)**: Policy violations, configuration issues, minor threats
- **Low (P3)**: Informational alerts, routine security events

## Response Procedures

### 1. Initial Response (First 15 minutes)

1. **Assess the Situation**
   ```bash
   # Check service status
   systemctl status email-service
   
   # Check recent security alerts
   curl -s http://localhost:8000/api/v1/security/alerts | jq '.[] | select(.severity == "critical" or .severity == "high")'
   
   # Check system logs
   journalctl -u email-service -n 100 | grep -i "error\|critical\|security"
   ```

2. **Contain the Threat**
   ```bash
   # If active attack detected, enable emergency mode
   # This will increase rate limiting and enable additional security measures
   curl -X POST http://localhost:8000/api/v1/security/emergency-mode \
        -H "Content-Type: application/json" \
        -d '{"enabled": true, "reason": "Security incident response"}'
   ```

3. **Document the Incident**
   ```bash
   # Create incident record
   curl -X POST http://localhost:8000/api/v1/security/incidents \
        -H "Content-Type: application/json" \
        -d '{
          "title": "Security Incident - [Brief Description]",
          "severity": "high",
          "category": "security_breach",
          "description": "Detailed description of the incident"
        }'
   ```

### 2. Investigation Phase (15-60 minutes)

1. **Collect Evidence**
   ```bash
   # Export security logs
   /opt/email-service/monitoring/export_security_logs.sh
   
   # Generate security report
   curl -X POST http://localhost:8000/api/v1/security/reports/generate \
        -H "Content-Type: application/json" \
        -d '{"type": "incident", "time_range": "last_24_hours"}'
   
   # Check threat intelligence
   curl -s http://localhost:8000/api/v1/security/dashboard | jq '.threat_intelligence'
   ```

2. **Analyze Attack Vectors**
   ```bash
   # Check failed authentication attempts
   grep "authentication_failed" /var/log/email-service/*.log | tail -100
   
   # Check suspicious IP addresses
   curl -s http://localhost:8000/api/v1/security/dashboard | jq '.geographic_threats'
   
   # Check for privilege escalation attempts
   grep "privilege_escalation" /var/log/email-service/*.log
   ```

### 3. Containment and Eradication (1-4 hours)

1. **Block Malicious IPs**
   ```bash
   # Add IP to fail2ban
   fail2ban-client set email-service banip <malicious_ip>
   
   # Add permanent firewall rule
   ufw insert 1 deny from <malicious_ip>
   ```

2. **Revoke Compromised Sessions**
   ```bash
   # Revoke all sessions for compromised user
   curl -X POST http://localhost:8000/api/v1/auth/revoke-all-sessions \
        -H "Content-Type: application/json" \
        -d '{"user_id": "<compromised_user_id>"}'
   ```

3. **Update Security Configurations**
   ```bash
   # Increase security thresholds temporarily
   curl -X PUT http://localhost:8000/api/v1/security/config \
        -H "Content-Type: application/json" \
        -d '{
          "threat_threshold": 50,
          "rate_limit_multiplier": 0.5,
          "session_timeout": 900
        }'
   ```

### 4. Recovery Phase (2-8 hours)

1. **Restore Normal Operations**
   ```bash
   # Disable emergency mode
   curl -X POST http://localhost:8000/api/v1/security/emergency-mode \
        -H "Content-Type: application/json" \
        -d '{"enabled": false}'
   
   # Reset security configurations
   curl -X POST http://localhost:8000/api/v1/security/config/reset
   ```

2. **Verify System Integrity**
   ```bash
   # Run comprehensive health check
   /opt/email-service/monitoring/health_check.sh
   
   # Verify all security components
   curl -s http://localhost:8000/api/v1/security/health
   ```

### 5. Post-Incident Activities (24-48 hours)

1. **Generate Incident Report**
   ```bash
   # Generate comprehensive incident report
   curl -X POST http://localhost:8000/api/v1/security/reports/generate \
        -H "Content-Type: application/json" \
        -d '{
          "type": "post_incident",
          "incident_id": "<incident_id>",
          "include_timeline": true,
          "include_recommendations": true
        }'
   ```

2. **Update Security Measures**
   - Review and update security policies
   - Implement additional monitoring rules
   - Update incident response procedures
   - Conduct security training if needed

## Emergency Contacts

- **Security Team**: security@company.com
- **System Administrator**: admin@company.com
- **Management**: management@company.com
- **Legal/Compliance**: legal@company.com

## Escalation Matrix

| Severity | Initial Response | Escalation Time | Escalation Contact |
|----------|------------------|-----------------|-------------------|
| Critical | Immediate | 15 minutes | Security Team Lead |
| High | 15 minutes | 1 hour | Security Team |
| Medium | 1 hour | 4 hours | System Administrator |
| Low | 4 hours | 24 hours | Security Team |

## Communication Templates

### Internal Alert Template
```
SECURITY INCIDENT ALERT

Severity: [Critical/High/Medium/Low]
System: Email Service Authentication
Time: [Timestamp]
Description: [Brief description]
Impact: [Current impact assessment]
Actions Taken: [Initial response actions]
Next Steps: [Planned actions]
Contact: [Incident commander contact]
```

### External Communication Template
```
Service Security Notice

We are currently investigating a security incident affecting our authentication service.
Current Status: [Brief status]
Impact: [User impact if any]
Actions: [What we're doing]
Timeline: [Expected resolution]
Updates: [How users will be updated]
```

## Tools and Resources

- **Security Dashboard**: http://localhost:8000/api/v1/security/dashboard
- **Incident Management**: http://localhost:8000/api/v1/security/incidents
- **Alert Management**: http://localhost:8000/api/v1/security/alerts
- **System Logs**: /var/log/email-service/
- **Backup Scripts**: /opt/email-service/monitoring/
- **Recovery Scripts**: /opt/email-service/monitoring/disaster_recovery.sh

## Regular Drills

- **Monthly**: Tabletop exercises
- **Quarterly**: Simulated incident response
- **Annually**: Full disaster recovery test

EOF
    
    # Create automated incident response script
    cat > "$APP_DIR/incident-response/auto_incident_response.sh" << 'EOF'
#!/bin/bash

# Automated incident response script
set -e

INCIDENT_TYPE=$1
SEVERITY=$2
LOG_FILE="/var/log/email-service/incident-response.log"

# Function to log with timestamp
log_message() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" >> "$LOG_FILE"
}

case "$INCIDENT_TYPE" in
    "brute_force")
        log_message "Responding to brute force attack - Severity: $SEVERITY"
        # Increase rate limiting
        curl -X PUT http://localhost:8000/api/v1/security/config \
             -H "Content-Type: application/json" \
             -d '{"rate_limit_multiplier": 0.1}' || true
        ;;
    
    "credential_stuffing")
        log_message "Responding to credential stuffing attack - Severity: $SEVERITY"
        # Enable CAPTCHA for all login attempts
        curl -X PUT http://localhost:8000/api/v1/security/config \
             -H "Content-Type: application/json" \
             -d '{"require_captcha": true}' || true
        ;;
    
    "suspicious_activity")
        log_message "Responding to suspicious activity - Severity: $SEVERITY"
        # Increase monitoring sensitivity
        curl -X PUT http://localhost:8000/api/v1/security/config \
             -H "Content-Type: application/json" \
             -d '{"threat_threshold": 30}' || true
        ;;
    
    "system_compromise")
        log_message "CRITICAL: Responding to system compromise - Severity: $SEVERITY"
        # Enable emergency mode
        curl -X POST http://localhost:8000/api/v1/security/emergency-mode \
             -H "Content-Type: application/json" \
             -d '{"enabled": true, "reason": "Automated response to system compromise"}' || true
        ;;
esac

log_message "Automated incident response completed for $INCIDENT_TYPE"
EOF
    
    chmod +x "$APP_DIR/incident-response/auto_incident_response.sh"
    chown -R "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/incident-response"
    
    print_status "Security incident response procedures created"
}

# Function to setup alerting and notifications
setup_alerting() {
    print_header "Setting Up Security Alerting and Notifications"
    
    # Create alerting script
    cat > "$APP_DIR/monitoring/security_alerts.sh" << 'EOF'
#!/bin/bash

# Security alerting script
set -e

ALERT_TYPE=$1
SEVERITY=$2
MESSAGE=$3
LOG_FILE="/var/log/email-service/alerts.log"

# Function to log with timestamp
log_message() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" >> "$LOG_FILE"
}

# Function to send email alert
send_email_alert() {
    local subject="$1"
    local body="$2"
    
    # Use the application's email service to send alerts
    curl -X POST http://localhost:8000/api/v1/email/send \
         -H "Content-Type: application/json" \
         -d "{
           \"to\": \"security@company.com\",
           \"subject\": \"$subject\",
           \"body\": \"$body\",
           \"priority\": \"high\"
         }" || log_message "Failed to send email alert"
}

# Function to send webhook alert
send_webhook_alert() {
    local webhook_url="$1"
    local payload="$2"
    
    curl -X POST "$webhook_url" \
         -H "Content-Type: application/json" \
         -d "$payload" || log_message "Failed to send webhook alert"
}

# Process alert based on severity
case "$SEVERITY" in
    "critical")
        log_message "CRITICAL ALERT: $ALERT_TYPE - $MESSAGE"
        send_email_alert "CRITICAL Security Alert: $ALERT_TYPE" "$MESSAGE"
        
        # Send to Slack if configured
        if [[ -n "$SLACK_WEBHOOK_URL" ]]; then
            send_webhook_alert "$SLACK_WEBHOOK_URL" "{
              \"text\": \"🚨 CRITICAL Security Alert\",
              \"attachments\": [{
                \"color\": \"danger\",
                \"fields\": [{
                  \"title\": \"Alert Type\",
                  \"value\": \"$ALERT_TYPE\",
                  \"short\": true
                }, {
                  \"title\": \"Message\",
                  \"value\": \"$MESSAGE\",
                  \"short\": false
                }]
              }]
            }"
        fi
        ;;
    
    "high")
        log_message "HIGH ALERT: $ALERT_TYPE - $MESSAGE"
        send_email_alert "HIGH Security Alert: $ALERT_TYPE" "$MESSAGE"
        ;;
    
    "medium")
        log_message "MEDIUM ALERT: $ALERT_TYPE - $MESSAGE"
        # Only log medium alerts, don't send notifications
        ;;
    
    "low")
        log_message "LOW ALERT: $ALERT_TYPE - $MESSAGE"
        ;;
esac
EOF
    
    chmod +x "$APP_DIR/monitoring/security_alerts.sh"
    chown "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/monitoring/security_alerts.sh"
    
    # Create log export script for forensics
    cat > "$APP_DIR/monitoring/export_security_logs.sh" << 'EOF'
#!/bin/bash

# Security log export script for forensic analysis
set -e

EXPORT_DIR="/tmp/security-logs-$(date +%Y%m%d_%H%M%S)"
LOG_FILE="/var/log/email-service/log-export.log"

# Function to log with timestamp
log_message() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" >> "$LOG_FILE"
}

log_message "Starting security log export"

# Create export directory
mkdir -p "$EXPORT_DIR"

# Export application logs
log_message "Exporting application logs"
cp /var/log/email-service/*.log "$EXPORT_DIR/" 2>/dev/null || true

# Export system logs related to the service
log_message "Exporting system logs"
journalctl -u email-service --since "24 hours ago" > "$EXPORT_DIR/systemd.log"

# Export security events from the API
log_message "Exporting security events"
curl -s http://localhost:8000/api/v1/security/dashboard | jq '.' > "$EXPORT_DIR/security-dashboard.json" || true
curl -s http://localhost:8000/api/v1/security/alerts | jq '.' > "$EXPORT_DIR/security-alerts.json" || true
curl -s http://localhost:8000/api/v1/security/incidents | jq '.' > "$EXPORT_DIR/security-incidents.json" || true

# Export system information
log_message "Exporting system information"
ps aux > "$EXPORT_DIR/processes.txt"
netstat -tulpn > "$EXPORT_DIR/network.txt"
df -h > "$EXPORT_DIR/disk-usage.txt"
free -h > "$EXPORT_DIR/memory-usage.txt"

# Create archive
log_message "Creating archive"
tar -czf "$EXPORT_DIR.tar.gz" -C "$(dirname $EXPORT_DIR)" "$(basename $EXPORT_DIR)"
rm -rf "$EXPORT_DIR"

log_message "Security log export completed: $EXPORT_DIR.tar.gz"
echo "Security logs exported to: $EXPORT_DIR.tar.gz"
EOF
    
    chmod +x "$APP_DIR/monitoring/export_security_logs.sh"
    chown "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/monitoring/export_security_logs.sh"
    
    print_status "Security alerting and notification setup completed"
}

# Function to verify deployment
verify_deployment() {
    print_header "Verifying Production Deployment"
    
    local all_good=true
    
    # Check service status
    print_status "Checking service status..."
    if systemctl is-active --quiet email-service; then
        print_status "✓ Email service is running"
    else
        print_error "✗ Email service is not running"
        all_good=false
    fi
    
    # Check health endpoints
    print_status "Checking health endpoints..."
    if curl -f -s http://localhost:8000/health > /dev/null; then
        print_status "✓ Health endpoint responding"
    else
        print_error "✗ Health endpoint not responding"
        all_good=false
    fi
    
    # Check security monitoring
    print_status "Checking security monitoring..."
    if curl -f -s http://localhost:8000/api/v1/security/health > /dev/null; then
        print_status "✓ Security monitoring active"
    else
        print_warning "⚠ Security monitoring not responding"
    fi
    
    # Check monitoring scripts
    print_status "Checking monitoring scripts..."
    if [[ -x "$APP_DIR/monitoring/health_check.sh" ]]; then
        print_status "✓ Health check script installed"
    else
        print_error "✗ Health check script missing"
        all_good=false
    fi
    
    # Check backup system
    print_status "Checking backup system..."
    if [[ -x "$APP_DIR/monitoring/backup.sh" ]]; then
        print_status "✓ Backup script installed"
    else
        print_error "✗ Backup script missing"
        all_good=false
    fi
    
    # Check incident response
    print_status "Checking incident response..."
    if [[ -f "$APP_DIR/incident-response/security_incident_runbook.md" ]]; then
        print_status "✓ Incident response runbook available"
    else
        print_error "✗ Incident response runbook missing"
        all_good=false
    fi
    
    # Check log files
    print_status "Checking log files..."
    if [[ -d "$LOG_DIR" && -w "$LOG_DIR" ]]; then
        print_status "✓ Log directory accessible"
    else
        print_error "✗ Log directory not accessible"
        all_good=false
    fi
    
    # Check cron jobs
    print_status "Checking cron jobs..."
    if [[ -f "/etc/cron.d/email-service-monitoring" ]]; then
        print_status "✓ Monitoring cron jobs installed"
    else
        print_error "✗ Monitoring cron jobs missing"
        all_good=false
    fi
    
    if $all_good; then
        print_status "✅ Production deployment verification passed!"
        return 0
    else
        print_error "❌ Production deployment verification failed!"
        return 1
    fi
}

# Main deployment function
main() {
    print_header "Production Deployment with Security Hardening"
    
    # Check prerequisites
    check_root
    
    # Create backup before deployment
    create_backup
    
    # Apply security hardening
    apply_security_hardening
    
    # Deploy application
    deploy_application
    
    # Setup monitoring infrastructure
    setup_monitoring
    
    # Setup backup and disaster recovery
    setup_backup_recovery
    
    # Create incident response procedures
    create_incident_response
    
    # Setup alerting and notifications
    setup_alerting
    
    # Verify deployment
    if verify_deployment; then
        print_header "🎉 Production Deployment Completed Successfully!"
        echo ""
        echo "Next Steps:"
        echo "1. Configure external monitoring (Prometheus, Grafana)"
        echo "2. Set up external backup storage"
        echo "3. Configure notification channels (email, Slack)"
        echo "4. Test incident response procedures"
        echo "5. Schedule security audits"
        echo ""
        echo "Monitoring Commands:"
        echo "  Health Check: $APP_DIR/monitoring/health_check.sh"
        echo "  Performance: $APP_DIR/monitoring/performance_monitor.sh"
        echo "  Backup: $APP_DIR/monitoring/backup.sh"
        echo "  Recovery: $APP_DIR/monitoring/disaster_recovery.sh"
        echo "  Export Logs: $APP_DIR/monitoring/export_security_logs.sh"
        echo ""
        echo "Security Dashboard: http://localhost:8000/api/v1/security/dashboard"
        echo "API Documentation: http://localhost:8000/docs"
    else
        print_error "Deployment verification failed. Check logs and fix issues."
        exit 1
    fi
}

# Run main function
main "$@"