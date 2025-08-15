#!/usr/bin/env python3

"""
Production Deployment Verification for Goalkeeper Authentication Service

This script performs comprehensive verification of the production deployment,
including security checks, performance validation, and operational readiness.
"""

import asyncio
import json
import logging
import os
import subprocess
import sys
import time
from datetime import datetime
from typing import Dict, Any, List, Tuple
import aiohttp
import psutil

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    handlers=[
        logging.FileHandler('/var/log/email-service/deployment-verification.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class ProductionDeploymentVerifier:
    """Comprehensive production deployment verification system"""
    
    def __init__(self):
        self.app_url = "http://localhost:8000"
        self.service_name = "email-service"
        self.app_dir = "/opt/email-service"
        self.env_file = "/etc/email-service/.env"
        self.verification_results = []
        
    def add_result(self, category: str, test_name: str, status: str, message: str, details: Dict = None):
        """Add verification result"""
        result = {
            'category': category,
            'test_name': test_name,
            'status': status,  # 'pass', 'fail', 'warning'
            'message': message,
            'timestamp': datetime.now().isoformat(),
            'details': details or {}
        }
        self.verification_results.append(result)
        
        # Log result
        level = logging.INFO if status == 'pass' else logging.WARNING if status == 'warning' else logging.ERROR
        logger.log(level, f"{category}/{test_name}: {status.upper()} - {message}")
    
    def verify_system_requirements(self) -> bool:
        """Verify system requirements and configuration"""
        logger.info("Verifying system requirements...")
        all_passed = True
        
        # Check Python version
        try:
            python_version = sys.version_info
            if python_version >= (3, 11):
                self.add_result('system', 'python_version', 'pass', 
                              f"Python {python_version.major}.{python_version.minor}.{python_version.micro}")
            else:
                self.add_result('system', 'python_version', 'fail', 
                              f"Python version {python_version.major}.{python_version.minor} < 3.11")
                all_passed = False
        except Exception as e:
            self.add_result('system', 'python_version', 'fail', f"Failed to check Python version: {e}")
            all_passed = False
        
        # Check service user
        try:
            result = subprocess.run(['id', 'emailservice'], capture_output=True, text=True)
            if result.returncode == 0:
                self.add_result('system', 'service_user', 'pass', "Service user 'emailservice' exists")
            else:
                self.add_result('system', 'service_user', 'fail', "Service user 'emailservice' not found")
                all_passed = False
        except Exception as e:
            self.add_result('system', 'service_user', 'fail', f"Failed to check service user: {e}")
            all_passed = False
        
        # Check directories
        required_dirs = [
            '/opt/email-service',
            '/etc/email-service',
            '/var/log/email-service',
            '/opt/email-service-backups'
        ]
        
        for directory in required_dirs:
            if os.path.exists(directory):
                self.add_result('system', f'directory_{directory.replace("/", "_")}', 'pass', 
                              f"Directory {directory} exists")
            else:
                self.add_result('system', f'directory_{directory.replace("/", "_")}', 'fail', 
                              f"Directory {directory} missing")
                all_passed = False
        
        # Check environment file
        if os.path.exists(self.env_file):
            # Check permissions
            stat_info = os.stat(self.env_file)
            perms = oct(stat_info.st_mode)[-3:]
            if perms == '600':
                self.add_result('system', 'env_file_permissions', 'pass', 
                              f"Environment file has secure permissions ({perms})")
            else:
                self.add_result('system', 'env_file_permissions', 'warning', 
                              f"Environment file permissions ({perms}) should be 600")
        else:
            self.add_result('system', 'env_file', 'fail', "Environment file not found")
            all_passed = False
        
        return all_passed
    
    def verify_service_status(self) -> bool:
        """Verify systemd service status"""
        logger.info("Verifying service status...")
        all_passed = True
        
        try:
            # Check if service is active
            result = subprocess.run(['systemctl', 'is-active', self.service_name], 
                                  capture_output=True, text=True)
            if result.stdout.strip() == 'active':
                self.add_result('service', 'status', 'pass', "Service is active")
            else:
                self.add_result('service', 'status', 'fail', 
                              f"Service is not active: {result.stdout.strip()}")
                all_passed = False
            
            # Check if service is enabled
            result = subprocess.run(['systemctl', 'is-enabled', self.service_name], 
                                  capture_output=True, text=True)
            if result.stdout.strip() == 'enabled':
                self.add_result('service', 'enabled', 'pass', "Service is enabled for auto-start")
            else:
                self.add_result('service', 'enabled', 'warning', 
                              f"Service auto-start status: {result.stdout.strip()}")
            
            # Get service details
            result = subprocess.run(['systemctl', 'show', self.service_name, 
                                   '--property=MainPID,ActiveState,LoadState'], 
                                  capture_output=True, text=True)
            if result.returncode == 0:
                details = {}
                for line in result.stdout.strip().split('\n'):
                    if '=' in line:
                        key, value = line.split('=', 1)
                        details[key] = value
                
                self.add_result('service', 'details', 'pass', "Service details retrieved", details)
            
        except Exception as e:
            self.add_result('service', 'status_check', 'fail', f"Failed to check service status: {e}")
            all_passed = False
        
        return all_passed
    
    async def verify_application_endpoints(self) -> bool:
        """Verify application endpoints are responding"""
        logger.info("Verifying application endpoints...")
        all_passed = True
        
        # Critical endpoints that must work
        critical_endpoints = [
            ('/health', 'Health check endpoint'),
            ('/api/v1/docs', 'API documentation'),
            ('/api/v1/security/health', 'Security monitoring health')
        ]
        
        # Optional endpoints
        optional_endpoints = [
            ('/metrics', 'Prometheus metrics'),
            ('/api/v1/security/dashboard', 'Security dashboard')
        ]
        
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
                # Test critical endpoints
                for endpoint, description in critical_endpoints:
                    try:
                        start_time = time.time()
                        async with session.get(f"{self.app_url}{endpoint}") as response:
                            response_time = time.time() - start_time
                            
                            if response.status == 200:
                                self.add_result('endpoints', f'critical_{endpoint.replace("/", "_")}', 'pass',
                                              f"{description} responding ({response_time:.3f}s)",
                                              {'response_time': response_time, 'status_code': response.status})
                            else:
                                self.add_result('endpoints', f'critical_{endpoint.replace("/", "_")}', 'fail',
                                              f"{description} returned HTTP {response.status}",
                                              {'response_time': response_time, 'status_code': response.status})
                                all_passed = False
                    except Exception as e:
                        self.add_result('endpoints', f'critical_{endpoint.replace("/", "_")}', 'fail',
                                      f"{description} failed: {e}")
                        all_passed = False
                
                # Test optional endpoints
                for endpoint, description in optional_endpoints:
                    try:
                        start_time = time.time()
                        async with session.get(f"{self.app_url}{endpoint}") as response:
                            response_time = time.time() - start_time
                            
                            if response.status == 200:
                                self.add_result('endpoints', f'optional_{endpoint.replace("/", "_")}', 'pass',
                                              f"{description} responding ({response_time:.3f}s)",
                                              {'response_time': response_time, 'status_code': response.status})
                            else:
                                self.add_result('endpoints', f'optional_{endpoint.replace("/", "_")}', 'warning',
                                              f"{description} returned HTTP {response.status}",
                                              {'response_time': response_time, 'status_code': response.status})
                    except Exception as e:
                        self.add_result('endpoints', f'optional_{endpoint.replace("/", "_")}', 'warning',
                                      f"{description} failed: {e}")
        
        except Exception as e:
            self.add_result('endpoints', 'connection', 'fail', f"Failed to connect to application: {e}")
            all_passed = False
        
        return all_passed
    
    async def verify_security_configuration(self) -> bool:
        """Verify security configuration and monitoring"""
        logger.info("Verifying security configuration...")
        all_passed = True
        
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as session:
                # Check security dashboard
                try:
                    async with session.get(f"{self.app_url}/api/v1/security/dashboard") as response:
                        if response.status == 200:
                            data = await response.json()
                            
                            # Check threat detection is active
                            if data.get('threat_detection', {}).get('active', False):
                                self.add_result('security', 'threat_detection', 'pass', 
                                              "Threat detection is active")
                            else:
                                self.add_result('security', 'threat_detection', 'warning', 
                                              "Threat detection may not be active")
                            
                            # Check monitoring components
                            monitoring = data.get('monitoring', {})
                            if monitoring.get('active_monitors', 0) > 0:
                                self.add_result('security', 'monitoring', 'pass', 
                                              f"Security monitoring active ({monitoring.get('active_monitors')} monitors)")
                            else:
                                self.add_result('security', 'monitoring', 'warning', 
                                              "No active security monitors detected")
                        else:
                            self.add_result('security', 'dashboard', 'fail', 
                                          f"Security dashboard returned HTTP {response.status}")
                            all_passed = False
                except Exception as e:
                    self.add_result('security', 'dashboard', 'fail', f"Security dashboard check failed: {e}")
                    all_passed = False
                
                # Test authentication endpoints
                auth_endpoints = [
                    '/api/v1/auth/register',
                    '/api/v1/auth/login',
                    '/api/v1/auth/reset-password'
                ]
                
                for endpoint in auth_endpoints:
                    try:
                        # Test with invalid data to check error handling
                        async with session.post(f"{self.app_url}{endpoint}", 
                                              json={'test': 'invalid'}) as response:
                            if response.status in [400, 422]:  # Expected validation errors
                                self.add_result('security', f'auth_endpoint_{endpoint.split("/")[-1]}', 'pass',
                                              f"Authentication endpoint {endpoint} properly validates input")
                            else:
                                self.add_result('security', f'auth_endpoint_{endpoint.split("/")[-1]}', 'warning',
                                              f"Authentication endpoint {endpoint} returned unexpected status {response.status}")
                    except Exception as e:
                        self.add_result('security', f'auth_endpoint_{endpoint.split("/")[-1]}', 'warning',
                                      f"Could not test authentication endpoint {endpoint}: {e}")
        
        except Exception as e:
            self.add_result('security', 'configuration', 'fail', f"Security configuration check failed: {e}")
            all_passed = False
        
        return all_passed
    
    def verify_performance_metrics(self) -> bool:
        """Verify performance and resource usage"""
        logger.info("Verifying performance metrics...")
        all_passed = True
        
        try:
            # Get system resources
            cpu_percent = psutil.cpu_percent(interval=1)
            memory = psutil.virtual_memory()
            disk = psutil.disk_usage('/')
            
            # Check CPU usage
            if cpu_percent < 50:
                self.add_result('performance', 'cpu_usage', 'pass', 
                              f"CPU usage is healthy ({cpu_percent:.1f}%)")
            elif cpu_percent < 80:
                self.add_result('performance', 'cpu_usage', 'warning', 
                              f"CPU usage is elevated ({cpu_percent:.1f}%)")
            else:
                self.add_result('performance', 'cpu_usage', 'fail', 
                              f"CPU usage is high ({cpu_percent:.1f}%)")
                all_passed = False
            
            # Check memory usage
            if memory.percent < 70:
                self.add_result('performance', 'memory_usage', 'pass', 
                              f"Memory usage is healthy ({memory.percent:.1f}%)")
            elif memory.percent < 85:
                self.add_result('performance', 'memory_usage', 'warning', 
                              f"Memory usage is elevated ({memory.percent:.1f}%)")
            else:
                self.add_result('performance', 'memory_usage', 'fail', 
                              f"Memory usage is high ({memory.percent:.1f}%)")
                all_passed = False
            
            # Check disk usage
            disk_percent = (disk.used / disk.total) * 100
            if disk_percent < 80:
                self.add_result('performance', 'disk_usage', 'pass', 
                              f"Disk usage is healthy ({disk_percent:.1f}%)")
            elif disk_percent < 90:
                self.add_result('performance', 'disk_usage', 'warning', 
                              f"Disk usage is elevated ({disk_percent:.1f}%)")
            else:
                self.add_result('performance', 'disk_usage', 'fail', 
                              f"Disk usage is high ({disk_percent:.1f}%)")
                all_passed = False
            
            # Check if service process exists and get its metrics
            try:
                result = subprocess.run(['systemctl', 'show', self.service_name, '--property=MainPID'], 
                                      capture_output=True, text=True)
                if result.returncode == 0:
                    pid_line = result.stdout.strip()
                    if '=' in pid_line:
                        pid = int(pid_line.split('=')[1])
                        if pid > 0 and psutil.pid_exists(pid):
                            process = psutil.Process(pid)
                            proc_cpu = process.cpu_percent()
                            proc_memory = process.memory_percent()
                            
                            self.add_result('performance', 'process_metrics', 'pass',
                                          f"Process metrics - CPU: {proc_cpu:.1f}%, Memory: {proc_memory:.1f}%",
                                          {'process_cpu': proc_cpu, 'process_memory': proc_memory})
            except Exception as e:
                self.add_result('performance', 'process_metrics', 'warning', 
                              f"Could not get process metrics: {e}")
        
        except Exception as e:
            self.add_result('performance', 'metrics', 'fail', f"Performance metrics check failed: {e}")
            all_passed = False
        
        return all_passed
    
    def verify_backup_system(self) -> bool:
        """Verify backup and disaster recovery system"""
        logger.info("Verifying backup system...")
        all_passed = True
        
        # Check backup directories
        backup_dirs = [
            '/opt/email-service-backups/daily',
            '/opt/email-service-backups/weekly',
            '/opt/email-service-backups/monthly'
        ]
        
        for backup_dir in backup_dirs:
            if os.path.exists(backup_dir):
                self.add_result('backup', f'directory_{backup_dir.split("/")[-1]}', 'pass',
                              f"Backup directory {backup_dir} exists")
            else:
                self.add_result('backup', f'directory_{backup_dir.split("/")[-1]}', 'fail',
                              f"Backup directory {backup_dir} missing")
                all_passed = False
        
        # Check backup scripts
        backup_scripts = [
            '/opt/email-service/monitoring/backup.sh',
            '/opt/email-service/monitoring/disaster_recovery.sh'
        ]
        
        for script in backup_scripts:
            if os.path.exists(script) and os.access(script, os.X_OK):
                self.add_result('backup', f'script_{os.path.basename(script)}', 'pass',
                              f"Backup script {script} exists and is executable")
            else:
                self.add_result('backup', f'script_{os.path.basename(script)}', 'fail',
                              f"Backup script {script} missing or not executable")
                all_passed = False
        
        # Check cron jobs
        try:
            result = subprocess.run(['crontab', '-l', '-u', 'emailservice'], 
                                  capture_output=True, text=True)
            if result.returncode == 0 and 'backup.sh' in result.stdout:
                self.add_result('backup', 'cron_jobs', 'pass', "Backup cron jobs are configured")
            else:
                self.add_result('backup', 'cron_jobs', 'warning', "Backup cron jobs may not be configured")
        except Exception as e:
            self.add_result('backup', 'cron_jobs', 'warning', f"Could not check cron jobs: {e}")
        
        return all_passed
    
    def verify_monitoring_system(self) -> bool:
        """Verify monitoring and alerting system"""
        logger.info("Verifying monitoring system...")
        all_passed = True
        
        # Check monitoring scripts
        monitoring_scripts = [
            '/opt/email-service/monitoring/health_check.sh',
            '/opt/email-service/monitoring/performance_monitor.sh'
        ]
        
        for script in monitoring_scripts:
            if os.path.exists(script) and os.access(script, os.X_OK):
                self.add_result('monitoring', f'script_{os.path.basename(script)}', 'pass',
                              f"Monitoring script {script} exists and is executable")
            else:
                self.add_result('monitoring', f'script_{os.path.basename(script)}', 'fail',
                              f"Monitoring script {script} missing or not executable")
                all_passed = False
        
        # Check log files
        log_files = [
            '/var/log/email-service/email-service.log',
            '/var/log/email-service/access.log',
            '/var/log/email-service/error.log'
        ]
        
        for log_file in log_files:
            if os.path.exists(log_file):
                self.add_result('monitoring', f'log_{os.path.basename(log_file)}', 'pass',
                              f"Log file {log_file} exists")
            else:
                self.add_result('monitoring', f'log_{os.path.basename(log_file)}', 'warning',
                              f"Log file {log_file} not found (may be created on first run)")
        
        # Check logrotate configuration
        if os.path.exists('/etc/logrotate.d/email-service'):
            self.add_result('monitoring', 'logrotate', 'pass', "Log rotation is configured")
        else:
            self.add_result('monitoring', 'logrotate', 'warning', "Log rotation may not be configured")
        
        return all_passed
    
    async def run_comprehensive_verification(self) -> Dict[str, Any]:
        """Run all verification checks"""
        logger.info("Starting comprehensive production deployment verification")
        
        verification_start = time.time()
        
        # Run all verification checks
        checks = [
            ('System Requirements', self.verify_system_requirements),
            ('Service Status', self.verify_service_status),
            ('Application Endpoints', self.verify_application_endpoints),
            ('Security Configuration', self.verify_security_configuration),
            ('Performance Metrics', self.verify_performance_metrics),
            ('Backup System', self.verify_backup_system),
            ('Monitoring System', self.verify_monitoring_system)
        ]
        
        results = {}
        overall_status = 'pass'
        
        for check_name, check_func in checks:
            logger.info(f"Running {check_name} verification...")
            try:
                if asyncio.iscoroutinefunction(check_func):
                    check_result = await check_func()
                else:
                    check_result = check_func()
                
                results[check_name] = check_result
                if not check_result and overall_status == 'pass':
                    overall_status = 'fail'
            except Exception as e:
                logger.error(f"Verification check {check_name} failed: {e}")
                results[check_name] = False
                overall_status = 'fail'
                self.add_result('verification', check_name.lower().replace(' ', '_'), 'fail',
                              f"Verification check failed: {e}")
        
        verification_time = time.time() - verification_start
        
        # Compile summary
        total_tests = len(self.verification_results)
        passed_tests = len([r for r in self.verification_results if r['status'] == 'pass'])
        warning_tests = len([r for r in self.verification_results if r['status'] == 'warning'])
        failed_tests = len([r for r in self.verification_results if r['status'] == 'fail'])
        
        summary = {
            'overall_status': overall_status,
            'verification_time': verification_time,
            'total_tests': total_tests,
            'passed_tests': passed_tests,
            'warning_tests': warning_tests,
            'failed_tests': failed_tests,
            'success_rate': (passed_tests / total_tests * 100) if total_tests > 0 else 0,
            'check_results': results,
            'detailed_results': self.verification_results,
            'timestamp': datetime.now().isoformat()
        }
        
        logger.info(f"Verification completed in {verification_time:.2f}s - "
                   f"Status: {overall_status}, "
                   f"Tests: {passed_tests}/{total_tests} passed, "
                   f"{warning_tests} warnings, {failed_tests} failed")
        
        return summary

async def main():
    """Main function"""
    verifier = ProductionDeploymentVerifier()
    
    try:
        results = await verifier.run_comprehensive_verification()
        
        # Print summary
        print(f"\n{'='*60}")
        print("PRODUCTION DEPLOYMENT VERIFICATION SUMMARY")
        print(f"{'='*60}")
        print(f"Overall Status: {results['overall_status'].upper()}")
        print(f"Verification Time: {results['verification_time']:.2f} seconds")
        print(f"Success Rate: {results['success_rate']:.1f}%")
        print(f"Tests: {results['passed_tests']}/{results['total_tests']} passed, "
              f"{results['warning_tests']} warnings, {results['failed_tests']} failed")
        
        # Print detailed results by category
        categories = {}
        for result in results['detailed_results']:
            category = result['category']
            if category not in categories:
                categories[category] = {'pass': 0, 'warning': 0, 'fail': 0, 'tests': []}
            categories[category][result['status']] += 1
            categories[category]['tests'].append(result)
        
        print(f"\n{'='*60}")
        print("DETAILED RESULTS BY CATEGORY")
        print(f"{'='*60}")
        
        for category, data in categories.items():
            print(f"\n{category.upper()}:")
            print(f"  ✓ {data['pass']} passed, ⚠ {data['warning']} warnings, ✗ {data['fail']} failed")
            
            # Show failed and warning tests
            for test in data['tests']:
                if test['status'] in ['fail', 'warning']:
                    icon = '✗' if test['status'] == 'fail' else '⚠'
                    print(f"    {icon} {test['test_name']}: {test['message']}")
        
        # Save results to file
        results_file = '/var/log/email-service/deployment-verification-results.json'
        try:
            os.makedirs(os.path.dirname(results_file), exist_ok=True)
            with open(results_file, 'w') as f:
                json.dump(results, f, indent=2)
            print(f"\nDetailed results saved to: {results_file}")
        except Exception as e:
            print(f"Warning: Could not save results to file: {e}")
        
        # Exit with appropriate code
        if results['overall_status'] == 'pass':
            print(f"\n🎉 Production deployment verification PASSED!")
            print("The system is ready for production use.")
            sys.exit(0)
        else:
            print(f"\n❌ Production deployment verification FAILED!")
            print("Please address the failed checks before deploying to production.")
            sys.exit(1)
            
    except Exception as e:
        logger.error(f"Verification failed: {e}")
        print(f"Verification failed: {e}")
        sys.exit(2)

if __name__ == "__main__":
    asyncio.run(main())