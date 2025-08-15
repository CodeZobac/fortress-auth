#!/bin/bash

# Performance Monitoring with Security Impact Analysis
# Monitors system performance and correlates with security events

set -e

# Configuration
APP_DIR="/opt/email-service"
SERVICE_USER="emailservice"
METRICS_DIR="/var/log/email-service/metrics"
LOG_FILE="/var/log/email-service/performance-security.log"
ALERT_THRESHOLD_FILE="/etc/email-service/performance-thresholds.json"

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

# Function to setup performance monitoring
setup_performance_monitoring() {
    print_header "Setting Up Performance Monitoring with Security Analysis"
    
    # Create directories
    m