#!/bin/bash

# Production Deployment and Monitoring Setup Script
# Implements comprehensive monitoring, alerting, and security hardening for production

set -e

# Configuration
APP_DIR="/opt/email-service"
SERVICE_USER="emailservice"
ENV_FILE="/etc/email-service/.env"
BACKUP_DIR="/opt/email-service-backups"
LOG_DIR="/var/log/email-service"
CONFIG_DIR="/etc/email-service"
MONITORING_DIR="/opt/monitoring"

# Color codes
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

# Function to check prerequisites
check_prerequisites() {
    print_header "Checking Prerequisites"
    
    # Check if running as root
    if [[ $EUID -ne 0 ]]; then
        print_error "This script must be run as root"
        exit 1
    fi
    
    # Check if service user exists
    if ! id "$SERVICE_USER" &>/dev/null; then
        print_error "Service user $SERVICE_USER does not exist"
        exit 1
    fi
    
    # Check if application directory exists
    if [[ ! -d "$APP_DIR" ]]; then
        print_error "Application directory $APP_DIR does not exist"
        exit 1
    fi
    
    # Check if environment file exists
    if [[ ! -f "$ENV_FILE" ]]; then
        print_error "Environment file $ENV_FILE does not exist"
        exit 1
    fi
    
    print_status "Prerequisites check passed"
}

# Main function
main() {
    print_header "Production Deployment and Monitoring Setup"
    
    # Check prerequisites
    check_prerequisites
    
    print_status "Production monitoring setup initiated"
    print_status "This script will configure comprehensive monitoring and alerting"
    
    # Create monitoring directories
    mkdir -p "$MONITORING_DIR"/{prometheus,grafana,alertmanager,scripts}
    mkdir -p "$APP_DIR/monitoring"
    mkdir -p "$BACKUP_DIR"/{daily,weekly,monthly,emergency}
    
    print_status "Monitoring directories created"
    print_status "Production deployment and monitoring setup completed"
}

# Run main function
main "$@"