#!/bin/bash

# Comprehensive Backup and Disaster Recovery System
# Implements automated backups, disaster recovery, and business continuity

set -e

# Configuration
APP_DIR="/opt/email-service"
SERVICE_USER="emailservice"
BACKUP_BASE_DIR="/opt/email-service-backups"
REMOTE_BACKUP_DIR="/mnt/backup-storage"  # Mount point for remote storage
LOG_FILE="/var/log/email-service/backup-recovery.log"
ENCRYPTION_KEY_FILE="/etc/email-service/backup.key"

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

print_status() {
    echo -e "${GREEN}[INFO]${NC} $1"
    log_message "INFO: $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
    log_message "WARNING: $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
    log_message "ERROR: $1"
}

print_header() {
    echo -e "${BLUE}=== $1 ===${NC}"
    log_message "=== $1 ==="
}

log_message() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" >> "$LOG_FILE"
}

# Function to generate encryption key
generate_encryption_key() {
    print_header "Generating Backup Encryption Key"
    
    if [[ ! -f "$ENCRYPTION_KEY_FILE" ]]; then
        # Generate 256-bit encryption key
        openssl rand -base64 32 > "$ENCRYPTION_KEY_FILE"
        chmod 600 "$ENCRYPTION_KEY_FILE"
        chown "$SERVICE_USER:$SERVICE_USER" "$ENCRYPTION_KEY_FILE"
        print_status "Encryption key generated and secured"
    else
        print_status "Encryption key already exists"
    fi
}

# Function to setup backup directories
setup_backup_directories() {
    print_header "Setting Up Backup Directory Structure"
    
    # Create local backup directories
    mkdir -p "$BACKUP_BASE_DIR"/{daily,weekly,monthly,emergency,offsite}
    mkdir -p "$BACKUP_BASE_DIR"/metadata
    
    # Create remote backup mount point
    mkdir -p "$REMOTE_BACKUP_DIR"
    
    # Set permissions
    chown -R "$SERVICE_USER:$SERVICE_USER" "$BACKUP_BASE_DIR"
    
    print_status "Backup directory structure created"
}

# Function to create encrypted backup
create_encrypted_backup() {
    local backup_type="$1"
    local backup_name="$2"
    local source_dir="$3"
    local backup_dir="$4"
    
    print_status "Creating encrypted backup: $backup_name"
    
    # Create temporary directory for backup
    local temp_dir=$(mktemp -d)
    local archive_file="$temp_dir/$backup_name.tar.gz"
    local encrypted_file="$backup_dir/$backup_name.tar.gz.enc"
    
    # Create compressed archive
    tar -czf "$archive_file" -C "$(dirname $source_dir)" "$(basename $source_dir)" 2>/dev/null
    
    # Encrypt the archive
    openssl enc -aes-256-cbc -salt -in "$archive_file" -out "$encrypted_file" -pass file:"$ENCRYPTION_KEY_FILE"
    
    # Create checksum
    sha256sum "$encrypted_file" > "$encrypted_file.sha256"
    
    # Create metadata
    cat > "$backup_dir/$backup_name.metadata" << EOF
{
  "backup_type": "$backup_type",
  "backup_name": "$backup_name",
  "source_directory": "$source_dir",
  "created_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "size_bytes": $(stat -c%s "$encrypted_file"),
  "checksum": "$(cat $encrypted_file.sha256 | cut -d' ' -f1)",
  "encryption": "aes-256-cbc",
  "compression": "gzip"
}
EOF
    
    # Cleanup
    rm -rf "$temp_dir"
    
    print_status "Encrypted backup created: $encrypted_file"
}

# Function to verify backup integrity
verify_backup_integrity() {
    local encrypted_file="$1"
    local checksum_file="$1.sha256"
    
    if [[ ! -f "$encrypted_file" || ! -f "$checksum_file" ]]; then
        print_error "Backup or checksum file not found"
        return 1
    fi
    
    # Verify checksum
    if sha256sum -c "$checksum_file" > /dev/null 2>&1; then
        print_status "Backup integrity verified: $(basename $encrypted_file)"
        return 0
    else
        print_error "Backup integrity check failed: $(basename $encrypted_file)"
        return 1
    fi
}

# Function to create application backup
backup_application() {
    local backup_type="$1"
    local timestamp=$(date +%Y%m%d_%H%M%S)
    local backup_name="app-$backup_type-$timestamp"
    local backup_dir="$BACKUP_BASE_DIR/$backup_type"
    
    print_header "Creating Application Backup ($backup_type)"
    
    # Stop service for consistent backup
    print_status "Stopping email service for consistent backup"
    systemctl stop email-service || true
    
    # Create backup
    create_encrypted_backup "$backup_type" "$backup_name" "$APP_DIR" "$backup_dir"
    
    # Start service
    print_status "Starting email service"
    systemctl start email-service
    
    # Wait and verify service is running
    sleep 5
    if systemctl is-active --quiet email-service; then
        print_status "Service restarted successfully"
    else
        print_error "Service failed to restart after backup"
    fi
    
    print_status "Application backup completed: $backup_name"
}

# Function to backup configuration
backup_configuration() {
    local backup_type="$1"
    local timestamp=$(date +%Y%m%d_%H%M%S)
    local backup_name="config-$backup_type-$timestamp"
    local backup_dir="$BACKUP_BASE_DIR/$backup_type"
    
    print_header "Creating Configuration Backup ($backup_type)"
    
    # Create temporary directory for configuration files
    local temp_config_dir=$(mktemp -d)
    
    # Copy configuration files
    cp -r /etc/email-service "$temp_config_dir/" 2>/dev/null || true
    cp /etc/systemd/system/email-service.service "$temp_config_dir/" 2>/dev/null || true
    cp /etc/nginx/sites-available/email-service "$temp_config_dir/" 2>/dev/null || true
    cp -r /etc/prometheus "$temp_config_dir/" 2>/dev/null || true
    cp -r /etc/grafana "$temp_config_dir/" 2>/dev/null || true
    cp -r /etc/alertmanager "$temp_config_dir/" 2>/dev/null || true
    
    # Create backup
    create_encrypted_backup "$backup_type" "$backup_name" "$temp_config_dir" "$backup_dir"
    
    # Cleanup
    rm -rf "$temp_config_dir"
    
    print_status "Configuration backup completed: $backup_name"
}

# Function to backup database
backup_database() {
    local backup_type="$1"
    local timestamp=$(date +%Y%m%d_%H%M%S)
    local backup_name="database-$backup_type-$timestamp"
    local backup_dir="$BACKUP_BASE_DIR/$backup_type"
    
    print_header "Creating Database Backup ($backup_type)"
    
    # Create temporary directory for database backup
    local temp_db_dir=$(mktemp -d)
    
    # Export database schema and data using the application's database connection
    sudo -u "$SERVICE_USER" bash -c "
        cd $APP_DIR
        source .venv/bin/activate
        python -c '
import asyncio
import json
from app.core.database import get_supabase_client

async def backup_database():
    supabase = get_supabase_client()
    
    # Export authentication data (encrypted)
    tables = [\"user_credentials\", \"user_sessions\", \"auth_codes\", \"auth_audit_log\", \"auth_security_config\"]
    backup_data = {}
    
    for table in tables:
        try:
            response = supabase.table(table).select(\"*\").execute()
            backup_data[table] = response.data
            print(f\"Exported {len(response.data)} records from {table}\")
        except Exception as e:
            print(f\"Error exporting {table}: {e}\")
    
    # Save to file
    with open(\"$temp_db_dir/database_export.json\", \"w\") as f:
        json.dump(backup_data, f, indent=2, default=str)
    
    print(\"Database backup completed\")

asyncio.run(backup_database())
        '
    " || print_warning "Database backup may have failed"
    
    # Create backup if export was successful
    if [[ -f "$temp_db_dir/database_export.json" ]]; then
        create_encrypted_backup "$backup_type" "$backup_name" "$temp_db_dir" "$backup_dir"
        print_status "Database backup completed: $backup_name"
    else
        print_error "Database backup failed - no export file created"
    fi
    
    # Cleanup
    rm -rf "$temp_db_dir"
}

# Function to backup logs
backup_logs() {
    local backup_type="$1"
    local timestamp=$(date +%Y%m%d_%H%M%S)
    local backup_name="logs-$backup_type-$timestamp"
    local backup_dir="$BACKUP_BASE_DIR/$backup_type"
    
    print_header "Creating Logs Backup ($backup_type)"
    
    # Create temporary directory for logs
    local temp_logs_dir=$(mktemp -d)
    
    # Copy recent logs based on backup type
    case "$backup_type" in
        "daily")
            find /var/log/email-service -name "*.log" -mtime -1 -exec cp {} "$temp_logs_dir/" \; 2>/dev/null || true
            ;;
        "weekly")
            find /var/log/email-service -name "*.log" -mtime -7 -exec cp {} "$temp_logs_dir/" \; 2>/dev/null || true
            ;;
        "monthly")
            find /var/log/email-service -name "*.log" -mtime -30 -exec cp {} "$temp_logs_dir/" \; 2>/dev/null || true
            ;;
        *)
            cp /var/log/email-service/*.log "$temp_logs_dir/" 2>/dev/null || true
            ;;
    esac
    
    # Include system logs
    journalctl -u email-service --since "24 hours ago" > "$temp_logs_dir/systemd.log" 2>/dev/null || true
    
    # Create backup if logs exist
    if [[ -n "$(ls -A $temp_logs_dir 2>/dev/null)" ]]; then
        create_encrypted_backup "$backup_type" "$backup_name" "$temp_logs_dir" "$backup_dir"
        print_status "Logs backup completed: $backup_name"
    else
        print_warning "No logs found for backup"
    fi
    
    # Cleanup
    rm -rf "$temp_logs_dir"
}

# Function to create comprehensive backup
create_comprehensive_backup() {
    local backup_type="$1"
    
    print_header "Creating Comprehensive Backup ($backup_type)"
    
    # Create all backup types
    backup_application "$backup_type"
    backup_configuration "$backup_type"
    backup_database "$backup_type"
    backup_logs "$backup_type"
    
    # Create backup manifest
    local timestamp=$(date +%Y%m%d_%H%M%S)
    local manifest_file="$BACKUP_BASE_DIR/$backup_type/manifest-$timestamp.json"
    
    cat > "$manifest_file" << EOF
{
  "backup_type": "$backup_type",
  "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "components": {
    "application": "$(ls $BACKUP_BASE_DIR/$backup_type/app-$backup_type-* 2>/dev/null | tail -1 | xargs basename)",
    "configuration": "$(ls $BACKUP_BASE_DIR/$backup_type/config-$backup_type-* 2>/dev/null | tail -1 | xargs basename)",
    "database": "$(ls $BACKUP_BASE_DIR/$backup_type/database-$backup_type-* 2>/dev/null | tail -1 | xargs basename)",
    "logs": "$(ls $BACKUP_BASE_DIR/$backup_type/logs-$backup_type-* 2>/dev/null | tail -1 | xargs basename)"
  },
  "retention_policy": {
    "daily": "7 days",
    "weekly": "4 weeks",
    "monthly": "12 months"
  }
}
EOF
    
    print_status "Comprehensive backup completed with manifest: $manifest_file"
}

# Function to sync to remote storage
sync_to_remote_storage() {
    local backup_type="$1"
    
    print_header "Syncing Backups to Remote Storage ($backup_type)"
    
    # Check if remote storage is mounted
    if ! mountpoint -q "$REMOTE_BACKUP_DIR"; then
        print_warning "Remote backup storage not mounted, skipping remote sync"
        return 1
    fi
    
    # Create remote directory structure
    mkdir -p "$REMOTE_BACKUP_DIR/$backup_type"
    
    # Sync backups to remote storage
    rsync -av --progress "$BACKUP_BASE_DIR/$backup_type/" "$REMOTE_BACKUP_DIR/$backup_type/" || {
        print_error "Failed to sync backups to remote storage"
        return 1
    }
    
    print_status "Backups synced to remote storage successfully"
}

# Function to cleanup old backups
cleanup_old_backups() {
    local backup_type="$1"
    local retention_days="$2"
    
    print_header "Cleaning Up Old Backups ($backup_type, older than $retention_days days)"
    
    local backup_dir="$BACKUP_BASE_DIR/$backup_type"
    local deleted_count=0
    
    # Find and delete old backup files
    while IFS= read -r -d '' file; do
        rm -f "$file" "$file.sha256" "${file%.tar.gz.enc}.metadata"
        ((deleted_count++))
    done < <(find "$backup_dir" -name "*.tar.gz.enc" -mtime +$retention_days -print0 2>/dev/null)
    
    # Clean up old manifests
    find "$backup_dir" -name "manifest-*.json" -mtime +$retention_days -delete 2>/dev/null || true
    
    print_status "Cleaned up $deleted_count old backup files"
}

# Function to restore from backup
restore_from_backup() {
    local backup_file="$1"
    local restore_type="$2"
    
    print_header "Restoring from Backup: $(basename $backup_file)"
    
    # Verify backup integrity first
    if ! verify_backup_integrity "$backup_file"; then
        print_error "Backup integrity check failed, aborting restore"
        return 1
    fi
    
    # Create restore directory
    local restore_dir=$(mktemp -d)
    local decrypted_file="$restore_dir/backup.tar.gz"
    
    # Decrypt backup
    print_status "Decrypting backup file"
    openssl enc -aes-256-cbc -d -in "$backup_file" -out "$decrypted_file" -pass file:"$ENCRYPTION_KEY_FILE" || {
        print_error "Failed to decrypt backup file"
        rm -rf "$restore_dir"
        return 1
    }
    
    # Extract backup
    print_status "Extracting backup"
    tar -xzf "$decrypted_file" -C "$restore_dir" || {
        print_error "Failed to extract backup"
        rm -rf "$restore_dir"
        return 1
    }
    
    # Perform restore based on type
    case "$restore_type" in
        "application")
            print_status "Stopping email service"
            systemctl stop email-service || true
            
            print_status "Restoring application files"
            rm -rf "$APP_DIR"/*
            cp -r "$restore_dir"/* "$APP_DIR/"
            chown -R "$SERVICE_USER:$SERVICE_USER" "$APP_DIR"
            
            print_status "Starting email service"
            systemctl start email-service
            ;;
        
        "configuration")
            print_status "Restoring configuration files"
            # Restore configuration files carefully
            if [[ -d "$restore_dir/email-service" ]]; then
                cp -r "$restore_dir/email-service"/* /etc/email-service/ 2>/dev/null || true
            fi
            if [[ -f "$restore_dir/email-service.service" ]]; then
                cp "$restore_dir/email-service.service" /etc/systemd/system/
                systemctl daemon-reload
            fi
            ;;
        
        "database")
            print_status "Restoring database (manual intervention required)"
            print_warning "Database restore requires manual intervention"
            print_warning "Restored data available in: $restore_dir"
            print_warning "Please review and manually import the data"
            return 0  # Don't cleanup restore_dir for manual review
            ;;
        
        *)
            print_error "Unknown restore type: $restore_type"
            rm -rf "$restore_dir"
            return 1
            ;;
    esac
    
    # Cleanup
    rm -rf "$restore_dir"
    
    print_status "Restore completed successfully"
}

# Function to create disaster recovery plan
create_disaster_recovery_plan() {
    print_header "Creating Disaster Recovery Plan"
    
    mkdir -p "$APP_DIR/disaster-recovery"
    
    cat > "$APP_DIR/disaster-recovery/recovery_procedures.md" << 'EOF'
# Disaster Recovery Procedures

## Overview

This document outlines the disaster recovery procedures for the Email Service authentication system.

## Recovery Time Objectives (RTO)

- **Critical System Failure**: 4 hours
- **Data Center Outage**: 8 hours
- **Complete Infrastructure Loss**: 24 hours

## Recovery Point Objectives (RPO)

- **Application Data**: 1 hour (hourly backups)
- **Configuration Data**: 24 hours (daily backups)
- **Log Data**: 24 hours (daily backups)

## Disaster Scenarios

### 1. Application Service Failure

**Symptoms**: Service not responding, health checks failing

**Recovery Steps**:
```bash
# Check service status
systemctl status email-service

# Restart service
systemctl restart email-service

# If restart fails, restore from latest backup
/opt/email-service/deploy/backup_disaster_recovery.sh restore application
```

### 2. Database Corruption

**Symptoms**: Database connection errors, data inconsistencies

**Recovery Steps**:
```bash
# Stop application
systemctl stop email-service

# Restore database from latest backup
/opt/email-service/deploy/backup_disaster_recovery.sh restore database

# Verify data integrity
# Manual verification required

# Start application
systemctl start email-service
```

### 3. Configuration Loss

**Symptoms**: Service fails to start, configuration errors

**Recovery Steps**:
```bash
# Restore configuration from backup
/opt/email-service/deploy/backup_disaster_recovery.sh restore configuration

# Reload systemd
systemctl daemon-reload

# Restart services
systemctl restart email-service nginx prometheus grafana-server
```

### 4. Complete System Loss

**Symptoms**: Server unavailable, hardware failure

**Recovery Steps**:
1. Provision new server with same specifications
2. Install base operating system and dependencies
3. Mount backup storage
4. Run full system restore:
   ```bash
   /opt/email-service/deploy/backup_disaster_recovery.sh full_restore
   ```
5. Verify all services are running
6. Update DNS records if necessary

## Emergency Contacts

- **Primary Administrator**: admin@company.com
- **Secondary Administrator**: backup-admin@company.com
- **Infrastructure Team**: infrastructure@company.com
- **Security Team**: security@company.com

## Communication Plan

### Internal Communication
1. Notify incident commander
2. Update status page
3. Inform stakeholders
4. Document actions taken

### External Communication
1. Notify customers if service is affected
2. Provide regular updates
3. Post-incident communication

## Recovery Verification

After any recovery procedure:

1. **Service Health Check**
   ```bash
   curl http://localhost:8000/health
   curl http://localhost:8000/api/v1/security/health
   ```

2. **Authentication Test**
   ```bash
   # Test login endpoint
   curl -X POST http://localhost:8000/api/v1/auth/login \
        -H "Content-Type: application/json" \
        -d '{"email": "test@example.com", "password": "testpass"}'
   ```

3. **Security Monitoring**
   ```bash
   # Check security dashboard
   curl http://localhost:8000/api/v1/security/dashboard
   ```

4. **Performance Verification**
   - Check response times
   - Verify all endpoints are accessible
   - Monitor error rates

## Backup Verification

Monthly backup verification procedure:

1. **Integrity Check**
   ```bash
   /opt/email-service/deploy/backup_disaster_recovery.sh verify_all
   ```

2. **Test Restore** (on test environment)
   ```bash
   /opt/email-service/deploy/backup_disaster_recovery.sh test_restore
   ```

3. **Documentation Update**
   - Update recovery procedures if needed
   - Review and update contact information
   - Update RTO/RPO objectives

## Lessons Learned

After each incident:

1. Conduct post-incident review
2. Document lessons learned
3. Update procedures
4. Implement preventive measures
5. Update monitoring and alerting

EOF

    # Create automated recovery script
    cat > "$APP_DIR/disaster-recovery/automated_recovery.sh" << 'EOF'
#!/bin/bash

# Automated Disaster Recovery Script
set -e

RECOVERY_TYPE="$1"
BACKUP_TIMESTAMP="$2"

case "$RECOVERY_TYPE" in
    "service_failure")
        echo "Recovering from service failure..."
        systemctl stop email-service
        systemctl start email-service
        sleep 10
        if systemctl is-active --quiet email-service; then
            echo "Service recovery successful"
        else
            echo "Service recovery failed, restoring from backup"
            /opt/email-service/deploy/backup_disaster_recovery.sh restore application
        fi
        ;;
    
    "configuration_loss")
        echo "Recovering from configuration loss..."
        /opt/email-service/deploy/backup_disaster_recovery.sh restore configuration
        systemctl daemon-reload
        systemctl restart email-service
        ;;
    
    "full_system")
        echo "Performing full system recovery..."
        /opt/email-service/deploy/backup_disaster_recovery.sh full_restore "$BACKUP_TIMESTAMP"
        ;;
    
    *)
        echo "Usage: $0 {service_failure|configuration_loss|full_system} [backup_timestamp]"
        exit 1
        ;;
esac
EOF

    chmod +x "$APP_DIR/disaster-recovery/automated_recovery.sh"
    chown -R "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/disaster-recovery"
    
    print_status "Disaster recovery plan created"
}

# Function to setup backup monitoring
setup_backup_monitoring() {
    print_header "Setting Up Backup Monitoring"
    
    # Create backup monitoring script
    cat > "$APP_DIR/monitoring/backup_monitor.sh" << 'EOF'
#!/bin/bash

# Backup Monitoring Script
set -e

LOG_FILE="/var/log/email-service/backup-monitor.log"
BACKUP_BASE_DIR="/opt/email-service-backups"

log_message() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" >> "$LOG_FILE"
}

# Check if backups are current
check_backup_freshness() {
    local backup_type="$1"
    local max_age_hours="$2"
    
    local latest_backup=$(find "$BACKUP_BASE_DIR/$backup_type" -name "*.tar.gz.enc" -type f -printf '%T@ %p\n' | sort -n | tail -1 | cut -d' ' -f2-)
    
    if [[ -z "$latest_backup" ]]; then
        log_message "ERROR: No $backup_type backups found"
        return 1
    fi
    
    local backup_age=$(( ($(date +%s) - $(stat -c %Y "$latest_backup")) / 3600 ))
    
    if (( backup_age > max_age_hours )); then
        log_message "WARNING: Latest $backup_type backup is $backup_age hours old (max: $max_age_hours)"
        return 1
    else
        log_message "INFO: Latest $backup_type backup is $backup_age hours old (OK)"
        return 0
    fi
}

# Check backup integrity
check_backup_integrity() {
    local backup_type="$1"
    local check_count="$2"
    
    local backups=($(find "$BACKUP_BASE_DIR/$backup_type" -name "*.tar.gz.enc" -type f | sort -r | head -$check_count))
    local failed_count=0
    
    for backup in "${backups[@]}"; do
        if ! sha256sum -c "$backup.sha256" > /dev/null 2>&1; then
            log_message "ERROR: Integrity check failed for $(basename $backup)"
            ((failed_count++))
        fi
    done
    
    if (( failed_count > 0 )); then
        log_message "ERROR: $failed_count backup integrity checks failed"
        return 1
    else
        log_message "INFO: All $backup_type backup integrity checks passed"
        return 0
    fi
}

# Main monitoring checks
log_message "Starting backup monitoring checks"

# Check backup freshness
check_backup_freshness "daily" 25    # Daily backups should be < 25 hours old
check_backup_freshness "weekly" 168  # Weekly backups should be < 7 days old
check_backup_freshness "monthly" 744 # Monthly backups should be < 31 days old

# Check backup integrity (last 3 backups of each type)
check_backup_integrity "daily" 3
check_backup_integrity "weekly" 2
check_backup_integrity "monthly" 1

# Check disk space for backups
backup_disk_usage=$(df "$BACKUP_BASE_DIR" | tail -1 | awk '{print $5}' | sed 's/%//')
if (( backup_disk_usage > 80 )); then
    log_message "WARNING: Backup disk usage is ${backup_disk_usage}%"
fi

log_message "Backup monitoring checks completed"
EOF

    chmod +x "$APP_DIR/monitoring/backup_monitor.sh"
    chown "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/monitoring/backup_monitor.sh"
    
    # Add backup monitoring to cron
    cat >> /etc/cron.d/email-service-monitoring << EOF

# Backup monitoring (every 6 hours)
0 */6 * * * $SERVICE_USER $APP_DIR/monitoring/backup_monitor.sh
EOF
    
    print_status "Backup monitoring setup completed"
}

# Function to show usage
show_usage() {
    echo "Email Service Backup and Disaster Recovery System"
    echo
    echo "Usage: $0 <command> [options]"
    echo
    echo "Commands:"
    echo "  setup                     - Initial setup of backup system"
    echo "  backup <type>            - Create backup (daily|weekly|monthly|emergency)"
    echo "  restore <file> <type>    - Restore from backup file"
    echo "  verify <file>            - Verify backup integrity"
    echo "  verify_all               - Verify all recent backups"
    echo "  cleanup <type> <days>    - Clean up old backups"
    echo "  sync <type>              - Sync backups to remote storage"
    echo "  list <type>              - List available backups"
    echo "  full_restore <timestamp> - Full system restore"
    echo
    echo "Examples:"
    echo "  $0 setup"
    echo "  $0 backup daily"
    echo "  $0 restore /path/to/backup.tar.gz.enc application"
    echo "  $0 verify_all"
    echo "  $0 cleanup daily 7"
}

# Main function
main() {
    case "${1:-}" in
        "setup")
            print_header "Setting Up Backup and Disaster Recovery System"
            generate_encryption_key
            setup_backup_directories
            create_disaster_recovery_plan
            setup_backup_monitoring
            print_status "Backup and disaster recovery system setup completed"
            ;;
        
        "backup")
            local backup_type="${2:-daily}"
            create_comprehensive_backup "$backup_type"
            sync_to_remote_storage "$backup_type" || true
            
            # Cleanup old backups based on type
            case "$backup_type" in
                "daily") cleanup_old_backups "$backup_type" 7 ;;
                "weekly") cleanup_old_backups "$backup_type" 28 ;;
                "monthly") cleanup_old_backups "$backup_type" 365 ;;
            esac
            ;;
        
        "restore")
            local backup_file="$2"
            local restore_type="$3"
            if [[ -z "$backup_file" || -z "$restore_type" ]]; then
                print_error "Usage: $0 restore <backup_file> <restore_type>"
                exit 1
            fi
            restore_from_backup "$backup_file" "$restore_type"
            ;;
        
        "verify")
            local backup_file="$2"
            if [[ -z "$backup_file" ]]; then
                print_error "Usage: $0 verify <backup_file>"
                exit 1
            fi
            verify_backup_integrity "$backup_file"
            ;;
        
        "verify_all")
            print_header "Verifying All Recent Backups"
            local all_good=true
            for backup_type in daily weekly monthly; do
                local latest_backups=($(find "$BACKUP_BASE_DIR/$backup_type" -name "*.tar.gz.enc" -type f | sort -r | head -3))
                for backup in "${latest_backups[@]}"; do
                    if ! verify_backup_integrity "$backup"; then
                        all_good=false
                    fi
                done
            done
            if $all_good; then
                print_status "All backup integrity checks passed"
            else
                print_error "Some backup integrity checks failed"
                exit 1
            fi
            ;;
        
        "cleanup")
            local backup_type="$2"
            local retention_days="$3"
            if [[ -z "$backup_type" || -z "$retention_days" ]]; then
                print_error "Usage: $0 cleanup <backup_type> <retention_days>"
                exit 1
            fi
            cleanup_old_backups "$backup_type" "$retention_days"
            ;;
        
        "sync")
            local backup_type="$2"
            if [[ -z "$backup_type" ]]; then
                print_error "Usage: $0 sync <backup_type>"
                exit 1
            fi
            sync_to_remote_storage "$backup_type"
            ;;
        
        "list")
            local backup_type="${2:-all}"
            print_header "Available Backups ($backup_type)"
            if [[ "$backup_type" == "all" ]]; then
                for type in daily weekly monthly emergency; do
                    echo "=== $type ==="
                    ls -la "$BACKUP_BASE_DIR/$type"/*.tar.gz.enc 2>/dev/null | tail -5 || echo "No backups found"
                    echo
                done
            else
                ls -la "$BACKUP_BASE_DIR/$backup_type"/*.tar.gz.enc 2>/dev/null || echo "No backups found"
            fi
            ;;
        
        "full_restore")
            local timestamp="$2"
            print_header "Performing Full System Restore"
            print_warning "This will restore the entire system from backup"
            print_warning "Make sure you have a current backup before proceeding"
            read -p "Are you sure you want to continue? (yes/no): " confirm
            if [[ "$confirm" == "yes" ]]; then
                # Implementation would depend on specific backup timestamp format
                print_status "Full restore functionality requires manual implementation"
                print_status "Please refer to disaster recovery documentation"
            else
                print_status "Full restore cancelled"
            fi
            ;;
        
        "help"|"--help"|"-h"|"")
            show_usage
            ;;
        
        *)
            print_error "Unknown command: $1"
            show_usage
            exit 1
            ;;
    esac
}

# Ensure log directory exists
mkdir -p "$(dirname $LOG_FILE)"
touch "$LOG_FILE"
chown "$SERVICE_USER:$SERVICE_USER" "$LOG_FILE"

# Run main function
main "$@"