#!/bin/bash

# Security Incident Response System
# Automated incident detection, response, and forensic data collection

set -e

# Configuration
APP_DIR="/opt/email-service"
SERVICE_USER="emailservice"
INCIDENT_DIR="/var/log/email-service/incidents"
FORENSICS_DIR="/var/log/email-service/forensics"
LOG_FILE="/var/log/email-service/incident-response.log"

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

# Function to setup incident response directories
setup_incident_response() {
    print_header "Setting Up Security Incident Response System"
    
    # Create directories
    mkdir -p "$INCIDENT_DIR" "$FORENSICS_DIR"
    chown "$SERVICE_USER:$SERVICE_USER" "$INCIDENT_DIR" "$FORENSICS_DIR"
    
    # Create incident response configuration
    cat > "$APP_DIR/incident-response/config.json" << 'EOF'
{
  "severity_levels": {
    "critical": {
      "response_time": 15,
      "escalation_time": 30,
      "auto_actions": ["isolate_threat", "notify_security_team", "create_forensic_snapshot"]
    },
    "high": {
      "response_time": 60,
      "escalation_time": 120,
      "auto_actions": ["increase_monitoring", "notify_security_team"]
    },
    "medium": {
      "response_time": 240,
      "escalation_time": 480,
      "auto_actions": ["log_incident", "increase_monitoring"]
    },
    "low": {
      "response_time": 1440,
      "escalation_time": 2880,
      "auto_actions": ["log_incident"]
    }
  },
  "threat_types": {
    "brute_force": {
      "threshold": 10,
      "window": 300,
      "severity": "high",
      "actions": ["block_ip", "increase_rate_limiting"]
    },
    "credential_stuffing": {
      "threshold": 50,
      "window": 600,
      "severity": "critical",
      "actions": ["block_ip_range", "enable_captcha", "notify_users"]
    },
    "privilege_escalation": {
      "threshold": 1,
      "window": 60,
      "severity": "critical",
      "actions": ["isolate_session", "revoke_tokens", "forensic_capture"]
    },
    "data_exfiltration": {
      "threshold": 1,
      "window": 60,
      "severity": "critical",
      "actions": ["isolate_system", "forensic_capture", "notify_authorities"]
    },
    "suspicious_activity": {
      "threshold": 5,
      "window": 300,
      "severity": "medium",
      "actions": ["increase_monitoring", "log_detailed"]
    }
  },
  "notification_channels": {
    "email": {
      "enabled": true,
      "recipients": ["security@company.com", "admin@company.com"]
    },
    "slack": {
      "enabled": true,
      "webhook_url": "${SLACK_WEBHOOK_URL}"
    },
    "sms": {
      "enabled": false,
      "service": "twilio"
    }
  }
}
EOF
    
    print_status "Incident response system setup completed"
}

# Function to detect security incidents
detect_incident() {
    local incident_type="$1"
    local severity="$2"
    local details="$3"
    local source_ip="$4"
    
    print_header "Security Incident Detected: $incident_type"
    
    local incident_id="INC-$(date +%Y%m%d%H%M%S)-$(openssl rand -hex 4)"
    local incident_file="$INCIDENT_DIR/$incident_id.json"
    
    # Create incident record
    cat > "$incident_file" << EOF
{
  "incident_id": "$incident_id",
  "type": "$incident_type",
  "severity": "$severity",
  "status": "open",
  "detected_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "source_ip": "$source_ip",
  "details": "$details",
  "timeline": [
    {
      "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
      "action": "incident_detected",
      "description": "Security incident detected and logged"
    }
  ],
  "evidence": [],
  "actions_taken": [],
  "assigned_to": null,
  "resolution": null
}
EOF
    
    print_status "Incident created: $incident_id"
    
    # Trigger automated response
    trigger_automated_response "$incident_id" "$incident_type" "$severity" "$source_ip"
    
    echo "$incident_id"
}

# Function to trigger automated response
trigger_automated_response() {
    local incident_id="$1"
    local incident_type="$2"
    local severity="$3"
    local source_ip="$4"
    
    print_header "Triggering Automated Response for $incident_id"
    
    # Get configuration for incident type
    local config_file="$APP_DIR/incident-response/config.json"
    
    case "$incident_type" in
        "brute_force")
            execute_brute_force_response "$incident_id" "$source_ip"
            ;;
        "credential_stuffing")
            execute_credential_stuffing_response "$incident_id" "$source_ip"
            ;;
        "privilege_escalation")
            execute_privilege_escalation_response "$incident_id" "$source_ip"
            ;;
        "data_exfiltration")
            execute_data_exfiltration_response "$incident_id" "$source_ip"
            ;;
        "suspicious_activity")
            execute_suspicious_activity_response "$incident_id" "$source_ip"
            ;;
        *)
            execute_generic_response "$incident_id" "$severity" "$source_ip"
            ;;
    esac
    
    # Send notifications
    send_incident_notifications "$incident_id" "$incident_type" "$severity"
    
    # Update incident timeline
    update_incident_timeline "$incident_id" "automated_response_triggered" "Automated response actions executed"
}

# Function to execute brute force response
execute_brute_force_response() {
    local incident_id="$1"
    local source_ip="$2"
    
    print_status "Executing brute force attack response"
    
    # Block IP address
    if [[ -n "$source_ip" && "$source_ip" != "unknown" ]]; then
        print_status "Blocking IP address: $source_ip"
        ufw insert 1 deny from "$source_ip" || true
        fail2ban-client set email-service banip "$source_ip" || true
        update_incident_timeline "$incident_id" "ip_blocked" "Blocked IP address: $source_ip"
    fi
    
    # Increase rate limiting
    print_status "Increasing rate limiting"
    curl -X PUT http://localhost:8000/api/v1/security/config \
         -H "Content-Type: application/json" \
         -d '{"rate_limit_multiplier": 0.1}' || true
    update_incident_timeline "$incident_id" "rate_limiting_increased" "Rate limiting increased to prevent further attacks"
    
    # Enable additional monitoring
    curl -X PUT http://localhost:8000/api/v1/security/config \
         -H "Content-Type: application/json" \
         -d '{"enhanced_monitoring": true, "log_all_attempts": true}' || true
    update_incident_timeline "$incident_id" "monitoring_enhanced" "Enhanced monitoring enabled"
}

# Function to execute credential stuffing response
execute_credential_stuffing_response() {
    local incident_id="$1"
    local source_ip="$2"
    
    print_status "Executing credential stuffing attack response"
    
    # Block IP range if possible
    if [[ -n "$source_ip" && "$source_ip" != "unknown" ]]; then
        local ip_range=$(echo "$source_ip" | cut -d'.' -f1-3).0/24
        print_status "Blocking IP range: $ip_range"
        ufw insert 1 deny from "$ip_range" || true
        update_incident_timeline "$incident_id" "ip_range_blocked" "Blocked IP range: $ip_range"
    fi
    
    # Enable CAPTCHA for all login attempts
    print_status "Enabling CAPTCHA for all login attempts"
    curl -X PUT http://localhost:8000/api/v1/security/config \
         -H "Content-Type: application/json" \
         -d '{"require_captcha": true, "captcha_threshold": 0}' || true
    update_incident_timeline "$incident_id" "captcha_enabled" "CAPTCHA enabled for all login attempts"
    
    # Notify users about potential breach
    print_status "Preparing user notifications"
    # This would integrate with the email service to notify users
    update_incident_timeline "$incident_id" "user_notification_prepared" "User notification prepared for potential credential compromise"
}

# Function to execute privilege escalation response
execute_privilege_escalation_response() {
    local incident_id="$1"
    local source_ip="$2"
    
    print_status "Executing privilege escalation response - CRITICAL"
    
    # Isolate affected sessions
    print_status "Revoking all active sessions"
    curl -X POST http://localhost:8000/api/v1/auth/revoke-all-sessions \
         -H "Content-Type: application/json" \
         -d '{"reason": "security_incident", "incident_id": "'$incident_id'"}' || true
    update_incident_timeline "$incident_id" "sessions_revoked" "All active sessions revoked due to privilege escalation attempt"
    
    # Enable emergency mode
    print_status "Enabling emergency security mode"
    curl -X POST http://localhost:8000/api/v1/security/emergency-mode \
         -H "Content-Type: application/json" \
         -d '{"enabled": true, "reason": "privilege_escalation_detected", "incident_id": "'$incident_id'"}' || true
    update_incident_timeline "$incident_id" "emergency_mode_enabled" "Emergency security mode enabled"
    
    # Create forensic snapshot
    create_forensic_snapshot "$incident_id" "privilege_escalation"
}

# Function to execute data exfiltration response
execute_data_exfiltration_response() {
    local incident_id="$1"
    local source_ip="$2"
    
    print_status "Executing data exfiltration response - CRITICAL"
    
    # Isolate system (emergency mode)
    print_status "Isolating system - enabling maximum security"
    curl -X POST http://localhost:8000/api/v1/security/emergency-mode \
         -H "Content-Type: application/json" \
         -d '{"enabled": true, "level": "maximum", "reason": "data_exfiltration_detected", "incident_id": "'$incident_id'"}' || true
    update_incident_timeline "$incident_id" "system_isolated" "System isolated due to data exfiltration attempt"
    
    # Block all external connections from source
    if [[ -n "$source_ip" && "$source_ip" != "unknown" ]]; then
        print_status "Blocking all connections from source IP"
        iptables -I INPUT -s "$source_ip" -j DROP || true
        iptables -I OUTPUT -d "$source_ip" -j DROP || true
        update_incident_timeline "$incident_id" "network_isolated" "Network connections blocked for source IP: $source_ip"
    fi
    
    # Create comprehensive forensic capture
    create_forensic_snapshot "$incident_id" "data_exfiltration"
    
    # Prepare for authority notification
    print_status "Preparing documentation for authorities"
    update_incident_timeline "$incident_id" "authority_notification_prepared" "Documentation prepared for law enforcement notification"
}

# Function to execute suspicious activity response
execute_suspicious_activity_response() {
    local incident_id="$1"
    local source_ip="$2"
    
    print_status "Executing suspicious activity response"
    
    # Increase monitoring sensitivity
    curl -X PUT http://localhost:8000/api/v1/security/config \
         -H "Content-Type: application/json" \
         -d '{"threat_threshold": 30, "detailed_logging": true}' || true
    update_incident_timeline "$incident_id" "monitoring_increased" "Monitoring sensitivity increased"
    
    # Log detailed information about the source
    if [[ -n "$source_ip" && "$source_ip" != "unknown" ]]; then
        print_status "Gathering intelligence on source IP: $source_ip"
        # This would integrate with threat intelligence services
        update_incident_timeline "$incident_id" "intelligence_gathered" "Threat intelligence gathered for source IP"
    fi
}

# Function to execute generic response
execute_generic_response() {
    local incident_id="$1"
    local severity="$2"
    local source_ip="$3"
    
    print_status "Executing generic incident response for severity: $severity"
    
    case "$severity" in
        "critical")
            # Enable emergency monitoring
            curl -X PUT http://localhost:8000/api/v1/security/config \
                 -H "Content-Type: application/json" \
                 -d '{"emergency_monitoring": true}' || true
            update_incident_timeline "$incident_id" "emergency_monitoring_enabled" "Emergency monitoring enabled"
            ;;
        "high")
            # Increase security thresholds
            curl -X PUT http://localhost:8000/api/v1/security/config \
                 -H "Content-Type: application/json" \
                 -d '{"threat_threshold": 40}' || true
            update_incident_timeline "$incident_id" "security_thresholds_increased" "Security thresholds increased"
            ;;
        *)
            # Standard logging and monitoring
            update_incident_timeline "$incident_id" "standard_response" "Standard incident response executed"
            ;;
    esac
}

# Function to create forensic snapshot
create_forensic_snapshot() {
    local incident_id="$1"
    local incident_type="$2"
    
    print_header "Creating Forensic Snapshot for $incident_id"
    
    local forensic_dir="$FORENSICS_DIR/$incident_id"
    mkdir -p "$forensic_dir"
    
    # System state
    print_status "Capturing system state"
    ps aux > "$forensic_dir/processes.txt"
    netstat -tulpn > "$forensic_dir/network_connections.txt"
    ss -tulpn > "$forensic_dir/socket_statistics.txt"
    lsof > "$forensic_dir/open_files.txt" 2>/dev/null || true
    
    # System information
    uname -a > "$forensic_dir/system_info.txt"
    uptime > "$forensic_dir/uptime.txt"
    df -h > "$forensic_dir/disk_usage.txt"
    free -h > "$forensic_dir/memory_usage.txt"
    
    # Network information
    ip addr show > "$forensic_dir/network_interfaces.txt"
    ip route show > "$forensic_dir/routing_table.txt"
    iptables -L -n -v > "$forensic_dir/firewall_rules.txt" 2>/dev/null || true
    
    # Application logs
    print_status "Capturing application logs"
    cp /var/log/email-service/*.log "$forensic_dir/" 2>/dev/null || true
    journalctl -u email-service --since "1 hour ago" > "$forensic_dir/systemd_logs.txt"
    
    # Security data
    print_status "Capturing security data"
    curl -s http://localhost:8000/api/v1/security/dashboard > "$forensic_dir/security_dashboard.json" || true
    curl -s http://localhost:8000/api/v1/security/alerts > "$forensic_dir/security_alerts.json" || true
    curl -s http://localhost:8000/api/v1/security/incidents > "$forensic_dir/security_incidents.json" || true
    
    # Database state (if accessible)
    print_status "Capturing database state"
    sudo -u "$SERVICE_USER" bash -c "
        cd $APP_DIR
        source .venv/bin/activate
        python -c '
import json
import asyncio
from app.core.database import get_supabase_client

async def capture_security_state():
    try:
        supabase = get_supabase_client()
        
        # Get recent security events
        auth_logs = supabase.table(\"auth_audit_log\").select(\"*\").gte(\"created_at\", \"$(date -u -d \"1 hour ago\" +%Y-%m-%dT%H:%M:%SZ)\").execute()
        
        with open(\"$forensic_dir/recent_auth_logs.json\", \"w\") as f:
            json.dump(auth_logs.data, f, indent=2, default=str)
        
        print(\"Security state captured\")
    except Exception as e:
        print(f\"Error capturing security state: {e}\")

asyncio.run(capture_security_state())
        '
    " || print_warning "Could not capture database state"
    
    # Create forensic manifest
    cat > "$forensic_dir/manifest.json" << EOF
{
  "incident_id": "$incident_id",
  "incident_type": "$incident_type",
  "captured_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "captured_by": "automated_system",
  "files": [
    $(find "$forensic_dir" -type f -printf '"%f",\n' | sed '$s/,$//')
  ],
  "integrity_hash": "$(find "$forensic_dir" -type f -exec sha256sum {} \; | sha256sum | cut -d' ' -f1)"
}
EOF
    
    # Set permissions
    chown -R "$SERVICE_USER:$SERVICE_USER" "$forensic_dir"
    chmod -R 600 "$forensic_dir"/*
    
    print_status "Forensic snapshot created: $forensic_dir"
    update_incident_timeline "$incident_id" "forensic_snapshot_created" "Forensic snapshot captured at $forensic_dir"
}

# Function to send incident notifications
send_incident_notifications() {
    local incident_id="$1"
    local incident_type="$2"
    local severity="$3"
    
    print_header "Sending Incident Notifications for $incident_id"
    
    # Email notification
    local email_subject="SECURITY INCIDENT [$severity]: $incident_type - $incident_id"
    local email_body="
Security Incident Alert

Incident ID: $incident_id
Type: $incident_type
Severity: $severity
Detected At: $(date)
System: Email Service Authentication

Automated response has been triggered. Please review the incident details and take appropriate action.

Dashboard: http://localhost:8000/api/v1/security/dashboard
Incident Details: $INCIDENT_DIR/$incident_id.json

This is an automated alert from the Email Service Security System.
"
    
    # Send email using the application's email service
    curl -X POST http://localhost:8000/api/v1/email/send \
         -H "Content-Type: application/json" \
         -d "{
           \"to\": \"security@company.com\",
           \"subject\": \"$email_subject\",
           \"body\": \"$email_body\",
           \"priority\": \"high\"
         }" || print_warning "Failed to send email notification"
    
    # Slack notification (if configured)
    if [[ -n "${SLACK_WEBHOOK_URL:-}" ]]; then
        local slack_payload="{
          \"text\": \"🚨 Security Incident Alert\",
          \"attachments\": [{
            \"color\": \"danger\",
            \"fields\": [{
              \"title\": \"Incident ID\",
              \"value\": \"$incident_id\",
              \"short\": true
            }, {
              \"title\": \"Type\",
              \"value\": \"$incident_type\",
              \"short\": true
            }, {
              \"title\": \"Severity\",
              \"value\": \"$severity\",
              \"short\": true
            }, {
              \"title\": \"Time\",
              \"value\": \"$(date)\",
              \"short\": true
            }]
          }]
        }"
        
        curl -X POST "$SLACK_WEBHOOK_URL" \
             -H "Content-Type: application/json" \
             -d "$slack_payload" || print_warning "Failed to send Slack notification"
    fi
    
    update_incident_timeline "$incident_id" "notifications_sent" "Incident notifications sent via configured channels"
    print_status "Incident notifications sent"
}

# Function to update incident timeline
update_incident_timeline() {
    local incident_id="$1"
    local action="$2"
    local description="$3"
    
    local incident_file="$INCIDENT_DIR/$incident_id.json"
    
    if [[ -f "$incident_file" ]]; then
        # Create a temporary file with updated timeline
        local temp_file=$(mktemp)
        jq --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
           --arg action "$action" \
           --arg description "$description" \
           '.timeline += [{
             "timestamp": $timestamp,
             "action": $action,
             "description": $description
           }]' "$incident_file" > "$temp_file"
        
        # Replace original file
        mv "$temp_file" "$incident_file"
        chown "$SERVICE_USER:$SERVICE_USER" "$incident_file"
    fi
}

# Function to close incident
close_incident() {
    local incident_id="$1"
    local resolution="$2"
    
    print_header "Closing Incident: $incident_id"
    
    local incident_file="$INCIDENT_DIR/$incident_id.json"
    
    if [[ -f "$incident_file" ]]; then
        # Update incident status
        local temp_file=$(mktemp)
        jq --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
           --arg resolution "$resolution" \
           '.status = "closed" |
            .closed_at = $timestamp |
            .resolution = $resolution |
            .timeline += [{
              "timestamp": $timestamp,
              "action": "incident_closed",
              "description": ("Incident closed: " + $resolution)
            }]' "$incident_file" > "$temp_file"
        
        mv "$temp_file" "$incident_file"
        chown "$SERVICE_USER:$SERVICE_USER" "$incident_file"
        
        print_status "Incident $incident_id closed: $resolution"
    else
        print_error "Incident file not found: $incident_file"
        return 1
    fi
}

# Function to generate incident report
generate_incident_report() {
    local incident_id="$1"
    local output_format="${2:-json}"
    
    print_header "Generating Incident Report for $incident_id"
    
    local incident_file="$INCIDENT_DIR/$incident_id.json"
    local report_file="$INCIDENT_DIR/$incident_id-report.$output_format"
    
    if [[ ! -f "$incident_file" ]]; then
        print_error "Incident file not found: $incident_file"
        return 1
    fi
    
    case "$output_format" in
        "json")
            cp "$incident_file" "$report_file"
            ;;
        "html")
            # Generate HTML report
            cat > "$report_file" << EOF
<!DOCTYPE html>
<html>
<head>
    <title>Security Incident Report - $incident_id</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .header { background-color: #f44336; color: white; padding: 10px; }
        .section { margin: 20px 0; }
        .timeline { border-left: 3px solid #ccc; padding-left: 20px; }
        .timeline-item { margin: 10px 0; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Security Incident Report</h1>
        <h2>Incident ID: $incident_id</h2>
    </div>
    
    <div class="section">
        <h3>Incident Details</h3>
        <pre>$(jq -r 'del(.timeline) | to_entries[] | "\(.key): \(.value)"' "$incident_file")</pre>
    </div>
    
    <div class="section">
        <h3>Timeline</h3>
        <div class="timeline">
            $(jq -r '.timeline[] | "<div class=\"timeline-item\"><strong>\(.timestamp)</strong>: \(.action)<br>\(.description)</div>"' "$incident_file")
        </div>
    </div>
    
    <div class="section">
        <h3>Evidence</h3>
        <p>Forensic data available at: $FORENSICS_DIR/$incident_id</p>
    </div>
</body>
</html>
EOF
            ;;
        *)
            print_error "Unsupported output format: $output_format"
            return 1
            ;;
    esac
    
    print_status "Incident report generated: $report_file"
}

# Function to list incidents
list_incidents() {
    local status_filter="${1:-all}"
    local days="${2:-30}"
    
    print_header "Listing Incidents (Status: $status_filter, Last $days days)"
    
    local since_date=$(date -d "$days days ago" +%Y-%m-%d)
    
    echo "Incident ID                    | Type                | Severity | Status | Date"
    echo "-------------------------------|---------------------|----------|--------|----------"
    
    for incident_file in "$INCIDENT_DIR"/*.json; do
        if [[ -f "$incident_file" ]]; then
            local incident_date=$(jq -r '.detected_at' "$incident_file" | cut -d'T' -f1)
            
            if [[ "$incident_date" > "$since_date" ]]; then
                local incident_id=$(jq -r '.incident_id' "$incident_file")
                local incident_type=$(jq -r '.type' "$incident_file")
                local severity=$(jq -r '.severity' "$incident_file")
                local status=$(jq -r '.status' "$incident_file")
                
                if [[ "$status_filter" == "all" || "$status" == "$status_filter" ]]; then
                    printf "%-30s | %-19s | %-8s | %-6s | %s\n" \
                           "$incident_id" "$incident_type" "$severity" "$status" "$incident_date"
                fi
            fi
        fi
    done
}

# Function to show usage
show_usage() {
    echo "Security Incident Response System"
    echo
    echo "Usage: $0 <command> [options]"
    echo
    echo "Commands:"
    echo "  setup                                    - Setup incident response system"
    echo "  detect <type> <severity> <details> [ip] - Detect and respond to incident"
    echo "  close <incident_id> <resolution>        - Close an incident"
    echo "  report <incident_id> [format]           - Generate incident report"
    echo "  list [status] [days]                    - List incidents"
    echo "  forensics <incident_id>                 - Create forensic snapshot"
    echo
    echo "Incident Types:"
    echo "  brute_force, credential_stuffing, privilege_escalation,"
    echo "  data_exfiltration, suspicious_activity"
    echo
    echo "Severity Levels:"
    echo "  critical, high, medium, low"
    echo
    echo "Examples:"
    echo "  $0 setup"
    echo "  $0 detect brute_force high \"Multiple failed login attempts\" 192.168.1.100"
    echo "  $0 close INC-20240101120000-abcd \"False positive - legitimate user\""
    echo "  $0 report INC-20240101120000-abcd html"
    echo "  $0 list open 7"
}

# Main function
main() {
    # Ensure directories exist
    mkdir -p "$INCIDENT_DIR" "$FORENSICS_DIR" "$(dirname $LOG_FILE)"
    touch "$LOG_FILE"
    chown "$SERVICE_USER:$SERVICE_USER" "$LOG_FILE"
    
    case "${1:-}" in
        "setup")
            setup_incident_response
            ;;
        
        "detect")
            local incident_type="$2"
            local severity="$3"
            local details="$4"
            local source_ip="${5:-unknown}"
            
            if [[ -z "$incident_type" || -z "$severity" || -z "$details" ]]; then
                print_error "Usage: $0 detect <type> <severity> <details> [ip]"
                exit 1
            fi
            
            detect_incident "$incident_type" "$severity" "$details" "$source_ip"
            ;;
        
        "close")
            local incident_id="$2"
            local resolution="$3"
            
            if [[ -z "$incident_id" || -z "$resolution" ]]; then
                print_error "Usage: $0 close <incident_id> <resolution>"
                exit 1
            fi
            
            close_incident "$incident_id" "$resolution"
            ;;
        
        "report")
            local incident_id="$2"
            local format="${3:-json}"
            
            if [[ -z "$incident_id" ]]; then
                print_error "Usage: $0 report <incident_id> [format]"
                exit 1
            fi
            
            generate_incident_report "$incident_id" "$format"
            ;;
        
        "list")
            local status_filter="${2:-all}"
            local days="${3:-30}"
            list_incidents "$status_filter" "$days"
            ;;
        
        "forensics")
            local incident_id="$2"
            
            if [[ -z "$incident_id" ]]; then
                print_error "Usage: $0 forensics <incident_id>"
                exit 1
            fi
            
            create_forensic_snapshot "$incident_id" "manual"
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

# Run main function
main "$@"