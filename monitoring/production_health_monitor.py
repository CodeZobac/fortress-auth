#!/usr/bin/env python3

"""
Production Health Monitor for Goalkeeper Authentication Service

This script provides comprehensive health monitoring with security analysis,
performance tracking, and automated alerting for production deployment.
"""

import asyncio
import json
import logging
import os
import sys
import time
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional
import aiohttp
import psutil
import subprocess

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    handlers=[
        logging.FileHandler('/var/log/email-service/health-monitor.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class ProductionHealthMonitor:
    """Comprehensive production health monitoring system"""
    
    def __init__(self):
        self.app_url = "http://localhost:8000"
        self.service_name = "email-service"
        self.config_file = "/etc/email-service/health-thresholds.json"
        self.alert_file = "/var/log/email-service/alerts.json"
        
        # Default thresholds
        self.thresholds = {
            "cpu_warning": 70,
            "cpu_critical": 85,
            "memory_warning": 75,
            "memory_critical": 90,
            "disk_warning": 80,
            "disk_critical": 95,
            "response_time_warning": 2.0,
            "response_time_critical": 5.0,
            "error_rate_warning": 5.0,
            "error_rate_critical": 10.0,
            "threat_score_warning": 60,
            "threat_score_critical": 80
        }
        
        self.load_config()
    
    def load_config(self):
        """Load configuration from file"""
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    config = json.load(f)
                    self.thresholds.update(config.get('thresholds', {}))
                logger.info("Configuration loaded from file")
        except Exception as e:
            logger.warning(f"Failed to load config: {e}, using defaults")
    
    async def check_service_status(self) -> Dict[str, Any]:
        """Check systemd service status"""
        try:
            result = subprocess.run(
                ['systemctl', 'is-active', self.service_name],
                capture_output=True,
                text=True
            )
            
            status = result.stdout.strip()
            is_active = status == 'active'
            
            # Get service details if active
            details = {}
            if is_active:
                # Get main PID
                pid_result = subprocess.run(
                    ['systemctl', 'show', self.service_name, '--property=MainPID'],
                    capture_output=True,
                    text=True
                )
                if pid_result.returncode == 0:
                    pid_line = pid_result.stdout.strip()
                    if '=' in pid_line:
                        details['pid'] = int(pid_line.split('=')[1])
            
            return {
                'status': 'healthy' if is_active else 'unhealthy',
                'active': is_active,
                'systemd_status': status,
                'details': details
            }
            
        except Exception as e:
            logger.error(f"Failed to check service status: {e}")
            return {
                'status': 'unknown',
                'active': False,
                'error': str(e)
            }
    
    async def check_application_health(self) -> Dict[str, Any]:
        """Check application health endpoints"""
        health_data = {
            'status': 'unknown',
            'response_time': 0,
            'endpoints': {}
        }
        
        endpoints = [
            '/health',
            '/api/v1/security/health',
            '/metrics'
        ]
        
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
                for endpoint in endpoints:
                    start_time = time.time()
                    try:
                        async with session.get(f"{self.app_url}{endpoint}") as response:
                            response_time = time.time() - start_time
                            
                            endpoint_data = {
                                'status_code': response.status,
                                'response_time': response_time,
                                'healthy': response.status == 200
                            }
                            
                            if endpoint == '/health':
                                health_data['response_time'] = response_time
                                if response.status == 200:
                                    try:
                                        data = await response.json()
                                        endpoint_data['data'] = data
                                    except:
                                        pass
                            
                            health_data['endpoints'][endpoint] = endpoint_data
                            
                    except Exception as e:
                        health_data['endpoints'][endpoint] = {
                            'error': str(e),
                            'healthy': False,
                            'response_time': time.time() - start_time
                        }
            
            # Determine overall health
            healthy_endpoints = sum(1 for ep in health_data['endpoints'].values() if ep.get('healthy', False))
            total_endpoints = len(endpoints)
            
            if healthy_endpoints == total_endpoints:
                health_data['status'] = 'healthy'
            elif healthy_endpoints > 0:
                health_data['status'] = 'degraded'
            else:
                health_data['status'] = 'unhealthy'
                
        except Exception as e:
            logger.error(f"Failed to check application health: {e}")
            health_data['error'] = str(e)
            health_data['status'] = 'unhealthy'
        
        return health_data
    
    def check_system_resources(self, pid: Optional[int] = None) -> Dict[str, Any]:
        """Check system and process resources"""
        resources = {
            'system': {},
            'process': {}
        }
        
        try:
            # System resources
            cpu_percent = psutil.cpu_percent(interval=1)
            memory = psutil.virtual_memory()
            disk = psutil.disk_usage('/')
            load_avg = os.getloadavg()
            
            resources['system'] = {
                'cpu_percent': cpu_percent,
                'memory_percent': memory.percent,
                'memory_available_gb': memory.available / (1024**3),
                'disk_percent': (disk.used / disk.total) * 100,
                'disk_free_gb': disk.free / (1024**3),
                'load_average': {
                    '1min': load_avg[0],
                    '5min': load_avg[1],
                    '15min': load_avg[2]
                }
            }
            
            # Process resources
            if pid and psutil.pid_exists(pid):
                try:
                    process = psutil.Process(pid)
                    with process.oneshot():
                        resources['process'] = {
                            'cpu_percent': process.cpu_percent(),
                            'memory_percent': process.memory_percent(),
                            'memory_rss_mb': process.memory_info().rss / (1024**2),
                            'num_threads': process.num_threads(),
                            'num_fds': process.num_fds() if hasattr(process, 'num_fds') else 0,
                            'connections': len(process.connections()),
                            'status': process.status()
                        }
                except psutil.NoSuchProcess:
                    resources['process']['error'] = 'Process not found'
                except Exception as e:
                    resources['process']['error'] = str(e)
            
        except Exception as e:
            logger.error(f"Failed to check system resources: {e}")
            resources['error'] = str(e)
        
        return resources
    
    async def check_security_metrics(self) -> Dict[str, Any]:
        """Check security monitoring metrics"""
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as session:
                async with session.get(f"{self.app_url}/api/v1/security/dashboard") as response:
                    if response.status == 200:
                        return await response.json()
                    else:
                        return {'error': f'HTTP {response.status}', 'status': 'unhealthy'}
        except Exception as e:
            logger.error(f"Failed to check security metrics: {e}")
            return {'error': str(e), 'status': 'unhealthy'}
    
    def analyze_health_status(self, health_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze health data and determine alerts"""
        alerts = []
        overall_status = 'healthy'
        
        # Check service status
        if not health_data.get('service', {}).get('active', False):
            alerts.append({
                'severity': 'critical',
                'category': 'service',
                'message': 'Email service is not running',
                'timestamp': datetime.now().isoformat()
            })
            overall_status = 'critical'
        
        # Check application health
        app_health = health_data.get('application', {})
        if app_health.get('status') == 'unhealthy':
            alerts.append({
                'severity': 'critical',
                'category': 'application',
                'message': 'Application health check failed',
                'timestamp': datetime.now().isoformat()
            })
            overall_status = 'critical'
        elif app_health.get('status') == 'degraded':
            alerts.append({
                'severity': 'warning',
                'category': 'application',
                'message': 'Application health is degraded',
                'timestamp': datetime.now().isoformat()
            })
            if overall_status == 'healthy':
                overall_status = 'warning'
        
        # Check response time
        response_time = app_health.get('response_time', 0)
        if response_time > self.thresholds['response_time_critical']:
            alerts.append({
                'severity': 'critical',
                'category': 'performance',
                'message': f'Response time is {response_time:.2f}s (critical threshold: {self.thresholds["response_time_critical"]}s)',
                'timestamp': datetime.now().isoformat()
            })
            overall_status = 'critical'
        elif response_time > self.thresholds['response_time_warning']:
            alerts.append({
                'severity': 'warning',
                'category': 'performance',
                'message': f'Response time is {response_time:.2f}s (warning threshold: {self.thresholds["response_time_warning"]}s)',
                'timestamp': datetime.now().isoformat()
            })
            if overall_status == 'healthy':
                overall_status = 'warning'
        
        # Check system resources
        resources = health_data.get('resources', {}).get('system', {})
        
        # CPU check
        cpu_percent = resources.get('cpu_percent', 0)
        if cpu_percent > self.thresholds['cpu_critical']:
            alerts.append({
                'severity': 'critical',
                'category': 'resources',
                'message': f'CPU usage is {cpu_percent:.1f}% (critical threshold: {self.thresholds["cpu_critical"]}%)',
                'timestamp': datetime.now().isoformat()
            })
            overall_status = 'critical'
        elif cpu_percent > self.thresholds['cpu_warning']:
            alerts.append({
                'severity': 'warning',
                'category': 'resources',
                'message': f'CPU usage is {cpu_percent:.1f}% (warning threshold: {self.thresholds["cpu_warning"]}%)',
                'timestamp': datetime.now().isoformat()
            })
            if overall_status == 'healthy':
                overall_status = 'warning'
        
        # Memory check
        memory_percent = resources.get('memory_percent', 0)
        if memory_percent > self.thresholds['memory_critical']:
            alerts.append({
                'severity': 'critical',
                'category': 'resources',
                'message': f'Memory usage is {memory_percent:.1f}% (critical threshold: {self.thresholds["memory_critical"]}%)',
                'timestamp': datetime.now().isoformat()
            })
            overall_status = 'critical'
        elif memory_percent > self.thresholds['memory_warning']:
            alerts.append({
                'severity': 'warning',
                'category': 'resources',
                'message': f'Memory usage is {memory_percent:.1f}% (warning threshold: {self.thresholds["memory_warning"]}%)',
                'timestamp': datetime.now().isoformat()
            })
            if overall_status == 'healthy':
                overall_status = 'warning'
        
        # Disk check
        disk_percent = resources.get('disk_percent', 0)
        if disk_percent > self.thresholds['disk_critical']:
            alerts.append({
                'severity': 'critical',
                'category': 'resources',
                'message': f'Disk usage is {disk_percent:.1f}% (critical threshold: {self.thresholds["disk_critical"]}%)',
                'timestamp': datetime.now().isoformat()
            })
            overall_status = 'critical'
        elif disk_percent > self.thresholds['disk_warning']:
            alerts.append({
                'severity': 'warning',
                'category': 'resources',
                'message': f'Disk usage is {disk_percent:.1f}% (warning threshold: {self.thresholds["disk_warning"]}%)',
                'timestamp': datetime.now().isoformat()
            })
            if overall_status == 'healthy':
                overall_status = 'warning'
        
        # Check security metrics
        security = health_data.get('security', {})
        threat_score = security.get('current_threat_score', 0)
        if threat_score > self.thresholds['threat_score_critical']:
            alerts.append({
                'severity': 'critical',
                'category': 'security',
                'message': f'Threat score is {threat_score} (critical threshold: {self.thresholds["threat_score_critical"]})',
                'timestamp': datetime.now().isoformat()
            })
            overall_status = 'critical'
        elif threat_score > self.thresholds['threat_score_warning']:
            alerts.append({
                'severity': 'warning',
                'category': 'security',
                'message': f'Threat score is {threat_score} (warning threshold: {self.thresholds["threat_score_warning"]})',
                'timestamp': datetime.now().isoformat()
            })
            if overall_status == 'healthy':
                overall_status = 'warning'
        
        return {
            'overall_status': overall_status,
            'alerts': alerts,
            'alert_count': len(alerts),
            'critical_alerts': len([a for a in alerts if a['severity'] == 'critical']),
            'warning_alerts': len([a for a in alerts if a['severity'] == 'warning'])
        }
    
    async def send_alerts(self, alerts: List[Dict[str, Any]]):
        """Send alerts to configured channels"""
        if not alerts:
            return
        
        # Save alerts to file
        try:
            alert_data = {
                'timestamp': datetime.now().isoformat(),
                'alerts': alerts
            }
            
            with open(self.alert_file, 'a') as f:
                f.write(json.dumps(alert_data) + '\n')
        except Exception as e:
            logger.error(f"Failed to save alerts: {e}")
        
        # Send to application alert system
        try:
            async with aiohttp.ClientSession() as session:
                for alert in alerts:
                    try:
                        async with session.post(
                            f"{self.app_url}/api/v1/security/alerts",
                            json=alert,
                            headers={'Content-Type': 'application/json'}
                        ) as response:
                            if response.status != 200:
                                logger.warning(f"Failed to send alert: HTTP {response.status}")
                    except Exception as e:
                        logger.error(f"Failed to send alert: {e}")
        except Exception as e:
            logger.error(f"Failed to send alerts: {e}")
    
    async def run_health_check(self) -> Dict[str, Any]:
        """Run comprehensive health check"""
        logger.info("Starting comprehensive health check")
        
        # Collect all health data
        health_data = {
            'timestamp': datetime.now().isoformat(),
            'service': await self.check_service_status(),
            'application': await self.check_application_health(),
            'security': await self.check_security_metrics()
        }
        
        # Add system resources
        service_pid = health_data['service'].get('details', {}).get('pid')
        health_data['resources'] = self.check_system_resources(service_pid)
        
        # Analyze health status and generate alerts
        analysis = self.analyze_health_status(health_data)
        health_data['analysis'] = analysis
        
        # Send alerts if any
        if analysis['alerts']:
            await self.send_alerts(analysis['alerts'])
        
        # Log summary
        logger.info(
            f"Health check completed - Status: {analysis['overall_status']}, "
            f"Alerts: {analysis['alert_count']} "
            f"(Critical: {analysis['critical_alerts']}, Warning: {analysis['warning_alerts']})"
        )
        
        return health_data

async def main():
    """Main function"""
    monitor = ProductionHealthMonitor()
    
    try:
        health_data = await monitor.run_health_check()
        
        # Print summary
        analysis = health_data['analysis']
        print(f"Overall Status: {analysis['overall_status']}")
        print(f"Alerts: {analysis['alert_count']}")
        
        if analysis['alerts']:
            print("\nAlerts:")
            for alert in analysis['alerts']:
                print(f"  [{alert['severity'].upper()}] {alert['category']}: {alert['message']}")
        
        # Exit with appropriate code
        if analysis['overall_status'] == 'critical':
            sys.exit(2)
        elif analysis['overall_status'] == 'warning':
            sys.exit(1)
        else:
            sys.exit(0)
            
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        print(f"Health check failed: {e}")
        sys.exit(2)

if __name__ == "__main__":
    asyncio.run(main())