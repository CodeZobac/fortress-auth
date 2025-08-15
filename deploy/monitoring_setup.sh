#!/bin/bash

# Monitoring Infrastructure Setup Script
# Sets up Prometheus, Grafana, and custom metrics collection

set -e

# Configuration
MONITORING_DIR="/opt/monitoring"
PROMETHEUS_VERSION="2.45.0"
GRAFANA_VERSION="10.0.0"
SERVICE_USER="emailservice"
APP_DIR="/opt/email-service"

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

# Function to install Prometheus
install_prometheus() {
    print_header "Installing Prometheus"
    
    # Create monitoring user
    useradd --no-create-home --shell /bin/false prometheus || true
    
    # Create directories
    mkdir -p /etc/prometheus /var/lib/prometheus
    chown prometheus:prometheus /etc/prometheus /var/lib/prometheus
    
    # Download and install Prometheus
    cd /tmp
    wget "https://github.com/prometheus/prometheus/releases/download/v${PROMETHEUS_VERSION}/prometheus-${PROMETHEUS_VERSION}.linux-amd64.tar.gz"
    tar xvf "prometheus-${PROMETHEUS_VERSION}.linux-amd64.tar.gz"
    
    # Copy binaries
    cp "prometheus-${PROMETHEUS_VERSION}.linux-amd64/prometheus" /usr/local/bin/
    cp "prometheus-${PROMETHEUS_VERSION}.linux-amd64/promtool" /usr/local/bin/
    chown prometheus:prometheus /usr/local/bin/prometheus /usr/local/bin/promtool
    
    # Copy console files
    cp -r "prometheus-${PROMETHEUS_VERSION}.linux-amd64/consoles" /etc/prometheus
    cp -r "prometheus-${PROMETHEUS_VERSION}.linux-amd64/console_libraries" /etc/prometheus
    chown -R prometheus:prometheus /etc/prometheus/consoles /etc/prometheus/console_libraries
    
    # Cleanup
    rm -rf "prometheus-${PROMETHEUS_VERSION}.linux-amd64"*
    
    print_status "Prometheus installed successfully"
}

# Function to configure Prometheus
configure_prometheus() {
    print_header "Configuring Prometheus"
    
    # Create Prometheus configuration
    cat > /etc/prometheus/prometheus.yml << 'EOF'
global:
  scrape_interval: 15s
  evaluation_interval: 15s

rule_files:
  - "email_service_rules.yml"

alerting:
  alertmanagers:
    - static_configs:
        - targets:
          - localhost:9093

scrape_configs:
  # Prometheus itself
  - job_name: 'prometheus'
    static_configs:
      - targets: ['localhost:9090']

  # Node Exporter
  - job_name: 'node'
    static_configs:
      - targets: ['localhost:9100']

  # Email Service Application
  - job_name: 'email-service'
    static_configs:
      - targets: ['localhost:8000']
    metrics_path: '/metrics'
    scrape_interval: 10s

  # Email Service Security Metrics
  - job_name: 'email-service-security'
    static_configs:
      - targets: ['localhost:8000']
    metrics_path: '/api/v1/security/metrics'
    scrape_interval: 30s

  # Custom Application Metrics
  - job_name: 'email-service-custom'
    static_configs:
      - targets: ['localhost:8001']
    metrics_path: '/metrics'
    scrape_interval: 15s
EOF

    # Create alerting rules
    cat > /etc/prometheus/email_service_rules.yml << 'EOF'
groups:
  - name: email_service_alerts
    rules:
      # Service availability
      - alert: EmailServiceDown
        expr: up{job="email-service"} == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "Email service is down"
          description: "Email service has been down for more than 1 minute"

      # High response time
      - alert: HighResponseTime
        expr: http_request_duration_seconds{quantile="0.95"} > 2
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "High response time detected"
          description: "95th percentile response time is {{ $value }}s"

      # High error rate
      - alert: HighErrorRate
        expr: rate(http_requests_total{status=~"5.."}[5m]) > 0.1
        for: 2m
        labels:
          severity: critical
        annotations:
          summary: "High error rate detected"
          description: "Error rate is {{ $value }} errors per second"

      # Security alerts
      - alert: HighThreatScore
        expr: security_threat_score > 80
        for: 1m
        labels:
          severity: high
        annotations:
          summary: "High threat score detected"
          description: "Threat score is {{ $value }}"

      - alert: FailedAuthenticationSpike
        expr: rate(authentication_failures_total[5m]) > 10
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Authentication failure spike"
          description: "{{ $value }} authentication failures per second"

      - alert: SuspiciousActivity
        expr: security_suspicious_events_total > 5
        for: 1m
        labels:
          severity: high
        annotations:
          summary: "Suspicious activity detected"
          description: "{{ $value }} suspicious events detected"

      # System resources
      - alert: HighMemoryUsage
        expr: (node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes) / node_memory_MemTotal_bytes > 0.9
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "High memory usage"
          description: "Memory usage is {{ $value | humanizePercentage }}"

      - alert: HighCPUUsage
        expr: 100 - (avg by(instance) (irate(node_cpu_seconds_total{mode="idle"}[5m])) * 100) > 80
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "High CPU usage"
          description: "CPU usage is {{ $value }}%"

      - alert: DiskSpaceLow
        expr: (node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"}) < 0.1
        for: 5m
        labels:
          severity: critical
        annotations:
          summary: "Low disk space"
          description: "Disk space is {{ $value | humanizePercentage }} full"
EOF

    # Set permissions
    chown prometheus:prometheus /etc/prometheus/prometheus.yml /etc/prometheus/email_service_rules.yml
    
    # Create systemd service
    cat > /etc/systemd/system/prometheus.service << 'EOF'
[Unit]
Description=Prometheus
Wants=network-online.target
After=network-online.target

[Service]
User=prometheus
Group=prometheus
Type=simple
ExecStart=/usr/local/bin/prometheus \
    --config.file /etc/prometheus/prometheus.yml \
    --storage.tsdb.path /var/lib/prometheus/ \
    --web.console.templates=/etc/prometheus/consoles \
    --web.console.libraries=/etc/prometheus/console_libraries \
    --web.listen-address=0.0.0.0:9090 \
    --web.enable-lifecycle \
    --storage.tsdb.retention.time=30d

[Install]
WantedBy=multi-user.target
EOF

    # Enable and start Prometheus
    systemctl daemon-reload
    systemctl enable prometheus
    systemctl start prometheus
    
    print_status "Prometheus configured and started"
}

# Function to install Grafana
install_grafana() {
    print_header "Installing Grafana"
    
    # Add Grafana repository
    apt-get install -y software-properties-common
    wget -q -O - https://packages.grafana.com/gpg.key | apt-key add -
    echo "deb https://packages.grafana.com/oss/deb stable main" | tee -a /etc/apt/sources.list.d/grafana.list
    
    # Install Grafana
    apt-get update
    apt-get install -y grafana
    
    # Enable and start Grafana
    systemctl daemon-reload
    systemctl enable grafana-server
    systemctl start grafana-server
    
    print_status "Grafana installed and started"
}

# Function to configure Grafana
configure_grafana() {
    print_header "Configuring Grafana"
    
    # Wait for Grafana to start
    sleep 10
    
    # Configure Grafana datasource (Prometheus)
    cat > /tmp/datasource.json << 'EOF'
{
  "name": "Prometheus",
  "type": "prometheus",
  "url": "http://localhost:9090",
  "access": "proxy",
  "isDefault": true
}
EOF

    # Add datasource
    curl -X POST \
         -H "Content-Type: application/json" \
         -d @/tmp/datasource.json \
         http://admin:admin@localhost:3000/api/datasources || true
    
    # Create Email Service Dashboard
    cat > /tmp/dashboard.json << 'EOF'
{
  "dashboard": {
    "id": null,
    "title": "Email Service Security Dashboard",
    "tags": ["email-service", "security"],
    "timezone": "browser",
    "panels": [
      {
        "id": 1,
        "title": "Service Status",
        "type": "stat",
        "targets": [
          {
            "expr": "up{job=\"email-service\"}",
            "legendFormat": "Service Up"
          }
        ],
        "gridPos": {"h": 8, "w": 12, "x": 0, "y": 0}
      },
      {
        "id": 2,
        "title": "Response Time",
        "type": "graph",
        "targets": [
          {
            "expr": "http_request_duration_seconds{quantile=\"0.95\"}",
            "legendFormat": "95th Percentile"
          }
        ],
        "gridPos": {"h": 8, "w": 12, "x": 12, "y": 0}
      },
      {
        "id": 3,
        "title": "Authentication Failures",
        "type": "graph",
        "targets": [
          {
            "expr": "rate(authentication_failures_total[5m])",
            "legendFormat": "Failures/sec"
          }
        ],
        "gridPos": {"h": 8, "w": 12, "x": 0, "y": 8}
      },
      {
        "id": 4,
        "title": "Threat Score",
        "type": "gauge",
        "targets": [
          {
            "expr": "security_threat_score",
            "legendFormat": "Current Threat Score"
          }
        ],
        "gridPos": {"h": 8, "w": 12, "x": 12, "y": 8}
      }
    ],
    "time": {
      "from": "now-1h",
      "to": "now"
    },
    "refresh": "30s"
  }
}
EOF

    # Import dashboard
    curl -X POST \
         -H "Content-Type: application/json" \
         -d @/tmp/dashboard.json \
         http://admin:admin@localhost:3000/api/dashboards/db || true
    
    # Cleanup
    rm -f /tmp/datasource.json /tmp/dashboard.json
    
    print_status "Grafana configured with Email Service dashboard"
}

# Function to create custom metrics exporter
create_metrics_exporter() {
    print_header "Creating Custom Metrics Exporter"
    
    # Create metrics exporter script
    cat > "$APP_DIR/monitoring/metrics_exporter.py" << 'EOF'
#!/usr/bin/env python3

"""
Custom metrics exporter for Email Service
Exports application-specific metrics in Prometheus format
"""

import asyncio
import json
import time
from datetime import datetime, timedelta
from typing import Dict, Any
import aiohttp
from aiohttp import web
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class EmailServiceMetricsExporter:
    def __init__(self):
        self.app_url = "http://localhost:8000"
        self.metrics_cache = {}
        self.cache_ttl = 30  # seconds
        
    async def fetch_security_metrics(self) -> Dict[str, Any]:
        """Fetch security metrics from the application"""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{self.app_url}/api/v1/security/dashboard") as response:
                    if response.status == 200:
                        return await response.json()
                    else:
                        logger.warning(f"Failed to fetch security metrics: {response.status}")
                        return {}
        except Exception as e:
            logger.error(f"Error fetching security metrics: {e}")
            return {}
    
    async def fetch_health_metrics(self) -> Dict[str, Any]:
        """Fetch health metrics from the application"""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{self.app_url}/health") as response:
                    if response.status == 200:
                        return await response.json()
                    else:
                        logger.warning(f"Failed to fetch health metrics: {response.status}")
                        return {}
        except Exception as e:
            logger.error(f"Error fetching health metrics: {e}")
            return {}
    
    def format_prometheus_metrics(self, data: Dict[str, Any]) -> str:
        """Format metrics in Prometheus format"""
        metrics = []
        timestamp = int(time.time() * 1000)
        
        # Security metrics
        if 'security_overview' in data:
            security = data['security_overview']
            metrics.append(f"security_threat_score {security.get('current_threat_level', 0)} {timestamp}")
            metrics.append(f"security_active_alerts {security.get('active_alerts', 0)} {timestamp}")
            metrics.append(f"security_incidents_today {security.get('incidents_today', 0)} {timestamp}")
        
        # Authentication metrics
        if 'authentication_stats' in data:
            auth = data['authentication_stats']
            metrics.append(f"authentication_failures_total {auth.get('failed_attempts_24h', 0)} {timestamp}")
            metrics.append(f"authentication_success_total {auth.get('successful_logins_24h', 0)} {timestamp}")
            metrics.append(f"authentication_blocked_ips {auth.get('blocked_ips', 0)} {timestamp}")
        
        # Performance metrics
        if 'performance_metrics' in data:
            perf = data['performance_metrics']
            metrics.append(f"response_time_avg {perf.get('avg_response_time', 0)} {timestamp}")
            metrics.append(f"active_sessions {perf.get('active_sessions', 0)} {timestamp}")
            metrics.append(f"requests_per_minute {perf.get('requests_per_minute', 0)} {timestamp}")
        
        # System health
        if 'system_health' in data:
            health = data['system_health']
            metrics.append(f"system_health_score {health.get('overall_score', 100)} {timestamp}")
            metrics.append(f"database_connections {health.get('database_connections', 0)} {timestamp}")
            metrics.append(f"memory_usage_percent {health.get('memory_usage_percent', 0)} {timestamp}")
        
        return '\n'.join(metrics) + '\n'
    
    async def get_cached_metrics(self) -> str:
        """Get metrics with caching"""
        now = time.time()
        
        # Check cache
        if ('data' in self.metrics_cache and 
            'timestamp' in self.metrics_cache and
            now - self.metrics_cache['timestamp'] < self.cache_ttl):
            return self.metrics_cache['data']
        
        # Fetch fresh data
        security_data = await self.fetch_security_metrics()
        health_data = await self.fetch_health_metrics()
        
        # Combine data
        combined_data = {**security_data, **health_data}
        
        # Format metrics
        metrics_text = self.format_prometheus_metrics(combined_data)
        
        # Cache results
        self.metrics_cache = {
            'data': metrics_text,
            'timestamp': now
        }
        
        return metrics_text
    
    async def metrics_handler(self, request):
        """HTTP handler for metrics endpoint"""
        try:
            metrics = await self.get_cached_metrics()
            return web.Response(text=metrics, content_type='text/plain')
        except Exception as e:
            logger.error(f"Error in metrics handler: {e}")
            return web.Response(text="# Error fetching metrics\n", 
                              content_type='text/plain', 
                              status=500)
    
    async def health_handler(self, request):
        """HTTP handler for health endpoint"""
        return web.Response(text="OK", content_type='text/plain')
    
    def create_app(self):
        """Create the web application"""
        app = web.Application()
        app.router.add_get('/metrics', self.metrics_handler)
        app.router.add_get('/health', self.health_handler)
        return app

async def main():
    """Main function"""
    exporter = EmailServiceMetricsExporter()
    app = exporter.create_app()
    
    runner = web.AppRunner(app)
    await runner.setup()
    
    site = web.TCPSite(runner, '0.0.0.0', 8001)
    await site.start()
    
    logger.info("Metrics exporter started on port 8001")
    
    # Keep running
    try:
        while True:
            await asyncio.sleep(1)
    except KeyboardInterrupt:
        logger.info("Shutting down metrics exporter")
    finally:
        await runner.cleanup()

if __name__ == '__main__':
    asyncio.run(main())
EOF

    # Create systemd service for metrics exporter
    cat > /etc/systemd/system/email-service-metrics.service << EOF
[Unit]
Description=Email Service Metrics Exporter
After=network.target email-service.service
Wants=email-service.service

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$APP_DIR
Environment=PATH=$APP_DIR/.venv/bin
ExecStart=$APP_DIR/.venv/bin/python $APP_DIR/monitoring/metrics_exporter.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

    # Set permissions and enable service
    chmod +x "$APP_DIR/monitoring/metrics_exporter.py"
    chown "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/monitoring/metrics_exporter.py"
    
    systemctl daemon-reload
    systemctl enable email-service-metrics
    systemctl start email-service-metrics
    
    print_status "Custom metrics exporter created and started"
}

# Function to setup alertmanager
setup_alertmanager() {
    print_header "Setting Up Alertmanager"
    
    # Create alertmanager user
    useradd --no-create-home --shell /bin/false alertmanager || true
    
    # Create directories
    mkdir -p /etc/alertmanager /var/lib/alertmanager
    chown alertmanager:alertmanager /etc/alertmanager /var/lib/alertmanager
    
    # Download and install Alertmanager
    cd /tmp
    wget "https://github.com/prometheus/alertmanager/releases/download/v0.25.0/alertmanager-0.25.0.linux-amd64.tar.gz"
    tar xvf "alertmanager-0.25.0.linux-amd64.tar.gz"
    
    # Copy binaries
    cp "alertmanager-0.25.0.linux-amd64/alertmanager" /usr/local/bin/
    cp "alertmanager-0.25.0.linux-amd64/amtool" /usr/local/bin/
    chown alertmanager:alertmanager /usr/local/bin/alertmanager /usr/local/bin/amtool
    
    # Create configuration
    cat > /etc/alertmanager/alertmanager.yml << 'EOF'
global:
  smtp_smarthost: 'localhost:587'
  smtp_from: 'alerts@company.com'

route:
  group_by: ['alertname']
  group_wait: 10s
  group_interval: 10s
  repeat_interval: 1h
  receiver: 'web.hook'

receivers:
  - name: 'web.hook'
    email_configs:
      - to: 'security@company.com'
        subject: 'Email Service Alert: {{ .GroupLabels.alertname }}'
        body: |
          {{ range .Alerts }}
          Alert: {{ .Annotations.summary }}
          Description: {{ .Annotations.description }}
          {{ end }}
    webhook_configs:
      - url: 'http://localhost:8000/api/v1/security/webhook/alert'
        send_resolved: true

inhibit_rules:
  - source_match:
      severity: 'critical'
    target_match:
      severity: 'warning'
    equal: ['alertname', 'dev', 'instance']
EOF

    chown alertmanager:alertmanager /etc/alertmanager/alertmanager.yml
    
    # Create systemd service
    cat > /etc/systemd/system/alertmanager.service << 'EOF'
[Unit]
Description=Alertmanager
Wants=network-online.target
After=network-online.target

[Service]
User=alertmanager
Group=alertmanager
Type=simple
ExecStart=/usr/local/bin/alertmanager \
    --config.file /etc/alertmanager/alertmanager.yml \
    --storage.path /var/lib/alertmanager/ \
    --web.listen-address=0.0.0.0:9093

[Install]
WantedBy=multi-user.target
EOF

    # Enable and start Alertmanager
    systemctl daemon-reload
    systemctl enable alertmanager
    systemctl start alertmanager
    
    # Cleanup
    rm -rf "alertmanager-0.25.0.linux-amd64"*
    
    print_status "Alertmanager configured and started"
}

# Function to configure firewall for monitoring
configure_monitoring_firewall() {
    print_header "Configuring Firewall for Monitoring"
    
    # Allow monitoring ports
    ufw allow 9090/tcp  # Prometheus
    ufw allow 3000/tcp  # Grafana
    ufw allow 9093/tcp  # Alertmanager
    ufw allow 9100/tcp  # Node Exporter
    ufw allow 8001/tcp  # Custom metrics exporter
    
    ufw reload
    
    print_status "Firewall configured for monitoring services"
}

# Function to create monitoring documentation
create_monitoring_docs() {
    print_header "Creating Monitoring Documentation"
    
    mkdir -p "$APP_DIR/docs"
    
    cat > "$APP_DIR/docs/monitoring_guide.md" << 'EOF'
# Email Service Monitoring Guide

## Overview

This guide covers the monitoring infrastructure for the Email Service authentication system.

## Components

### Prometheus (Port 9090)
- **URL**: http://localhost:9090
- **Purpose**: Metrics collection and alerting
- **Configuration**: /etc/prometheus/prometheus.yml

### Grafana (Port 3000)
- **URL**: http://localhost:3000
- **Default Login**: admin/admin
- **Purpose**: Visualization and dashboards

### Alertmanager (Port 9093)
- **URL**: http://localhost:9093
- **Purpose**: Alert routing and notification
- **Configuration**: /etc/alertmanager/alertmanager.yml

### Node Exporter (Port 9100)
- **URL**: http://localhost:9100/metrics
- **Purpose**: System metrics collection

### Custom Metrics Exporter (Port 8001)
- **URL**: http://localhost:8001/metrics
- **Purpose**: Application-specific metrics

## Key Metrics

### Security Metrics
- `security_threat_score`: Current threat level (0-100)
- `security_active_alerts`: Number of active security alerts
- `authentication_failures_total`: Total authentication failures
- `security_suspicious_events_total`: Suspicious activity count

### Performance Metrics
- `http_request_duration_seconds`: Request response times
- `http_requests_total`: Total HTTP requests
- `active_sessions`: Number of active user sessions
- `response_time_avg`: Average response time

### System Metrics
- `node_memory_MemAvailable_bytes`: Available memory
- `node_cpu_seconds_total`: CPU usage
- `node_filesystem_avail_bytes`: Available disk space

## Alerts

### Critical Alerts
- **EmailServiceDown**: Service is not responding
- **HighErrorRate**: Error rate > 10%
- **DiskSpaceLow**: Disk space < 10%

### Security Alerts
- **HighThreatScore**: Threat score > 80
- **FailedAuthenticationSpike**: > 10 failures/sec
- **SuspiciousActivity**: Suspicious events detected

### Performance Alerts
- **HighResponseTime**: 95th percentile > 2s
- **HighMemoryUsage**: Memory usage > 90%
- **HighCPUUsage**: CPU usage > 80%

## Dashboards

### Email Service Security Dashboard
- Service status and uptime
- Authentication metrics
- Security threat indicators
- Performance metrics

## Maintenance

### Daily Tasks
- Check dashboard for anomalies
- Review active alerts
- Verify all services are running

### Weekly Tasks
- Review alert rules and thresholds
- Check disk space for metrics storage
- Update dashboards if needed

### Monthly Tasks
- Review and optimize alert rules
- Clean up old metrics data
- Update monitoring components

## Troubleshooting

### Service Not Responding
```bash
# Check service status
systemctl status prometheus grafana-server alertmanager

# Check logs
journalctl -u prometheus -f
journalctl -u grafana-server -f
```

### Missing Metrics
```bash
# Check targets in Prometheus
curl http://localhost:9090/api/v1/targets

# Test metrics endpoints
curl http://localhost:8000/metrics
curl http://localhost:8001/metrics
```

### Alerts Not Firing
```bash
# Check alert rules
curl http://localhost:9090/api/v1/rules

# Check alertmanager
curl http://localhost:9093/api/v1/alerts
```

## Configuration Files

- Prometheus: `/etc/prometheus/prometheus.yml`
- Grafana: `/etc/grafana/grafana.ini`
- Alertmanager: `/etc/alertmanager/alertmanager.yml`
- Alert Rules: `/etc/prometheus/email_service_rules.yml`

## URLs

- Prometheus: http://localhost:9090
- Grafana: http://localhost:3000
- Alertmanager: http://localhost:9093
- Application Metrics: http://localhost:8001/metrics
- Security Dashboard: http://localhost:8000/api/v1/security/dashboard

EOF

    chown "$SERVICE_USER:$SERVICE_USER" "$APP_DIR/docs/monitoring_guide.md"
    
    print_status "Monitoring documentation created"
}

# Function to verify monitoring setup
verify_monitoring() {
    print_header "Verifying Monitoring Setup"
    
    local all_good=true
    
    # Check Prometheus
    if curl -f -s http://localhost:9090/-/healthy > /dev/null; then
        print_status "✓ Prometheus is healthy"
    else
        print_error "✗ Prometheus is not responding"
        all_good=false
    fi
    
    # Check Grafana
    if curl -f -s http://localhost:3000/api/health > /dev/null; then
        print_status "✓ Grafana is healthy"
    else
        print_error "✗ Grafana is not responding"
        all_good=false
    fi
    
    # Check Alertmanager
    if curl -f -s http://localhost:9093/-/healthy > /dev/null; then
        print_status "✓ Alertmanager is healthy"
    else
        print_error "✗ Alertmanager is not responding"
        all_good=false
    fi
    
    # Check Node Exporter
    if curl -f -s http://localhost:9100/metrics > /dev/null; then
        print_status "✓ Node Exporter is working"
    else
        print_error "✗ Node Exporter is not responding"
        all_good=false
    fi
    
    # Check Custom Metrics Exporter
    if curl -f -s http://localhost:8001/metrics > /dev/null; then
        print_status "✓ Custom Metrics Exporter is working"
    else
        print_error "✗ Custom Metrics Exporter is not responding"
        all_good=false
    fi
    
    if $all_good; then
        print_status "✅ All monitoring services are healthy!"
        return 0
    else
        print_error "❌ Some monitoring services are not working properly"
        return 1
    fi
}

# Main function
main() {
    print_header "Setting Up Monitoring Infrastructure"
    
    # Check if running as root
    if [[ $EUID -ne 0 ]]; then
        print_error "This script must be run as root"
        exit 1
    fi
    
    # Install and configure Prometheus
    install_prometheus
    configure_prometheus
    
    # Install and configure Grafana
    install_grafana
    configure_grafana
    
    # Create custom metrics exporter
    create_metrics_exporter
    
    # Setup Alertmanager
    setup_alertmanager
    
    # Configure firewall
    configure_monitoring_firewall
    
    # Create documentation
    create_monitoring_docs
    
    # Verify setup
    sleep 15  # Wait for services to fully start
    if verify_monitoring; then
        print_header "🎉 Monitoring Infrastructure Setup Complete!"
        echo ""
        echo "Access URLs:"
        echo "  Prometheus: http://localhost:9090"
        echo "  Grafana: http://localhost:3000 (admin/admin)"
        echo "  Alertmanager: http://localhost:9093"
        echo ""
        echo "Documentation: $APP_DIR/docs/monitoring_guide.md"
    else
        print_error "Monitoring setup completed with some issues. Check the logs."
        exit 1
    fi
}

# Run main function
main "$@"