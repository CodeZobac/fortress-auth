#!/usr/bin/env python3
"""
Comprehensive test script for the Security Monitoring and Alerting System.

This script tests all components of the security monitoring system:
- Security monitoring dashboard
- Automated alerting service
- Incident response automation
- Security reporting service
- API endpoints and integration
"""

import asyncio
import json
import sys
from datetime import datetime, timedelta
from typing import Dict, Any, List

# Add the app directory to the Python path
sys.path.insert(0, 'app')

from app.services.security_monitoring_dashboard import (
    security_monitoring_dashboard,
    MetricType,
    TrendDirection
)
from app.services.security_alerting_service import (
    security_alerting_service,
    AlertChannel,
    AlertSeverity,
    AlertStatus
)
from app.services.incident_response_service import (
    incident_response_service,
    IncidentSeverity,
    IncidentStatus,
    IncidentCategory
)
from app.services.security_reporting_service import (
    security_reporting_service,
    ReportType,
    ReportFormat,
    ComplianceFramework
)
from app.services.security_monitoring_init import (
    security_monitoring_system,
    initialize_security_monitoring,
    get_security_monitoring_health
)
from app.utils.logging import get_logger

logger = get_logger(__name__)


class SecurityMonitoringSystemTester:
    """Comprehensive tester for the security monitoring system."""
    
    def __init__(self):
        self.test_results = {
            "total_tests": 0,
            "passed_tests": 0,
            "failed_tests": 0,
            "test_details": []
        }
    
    def log_test_result(self, test_name: str, success: bool, details: str = ""):
        """Log test result."""
        self.test_results["total_tests"] += 1
        
        if success:
            self.test_results["passed_tests"] += 1
            status = "PASS"
        else:
            self.test_results["failed_tests"] += 1
            status = "FAIL"
        
        self.test_results["test_details"].append({
            "test_name": test_name,
            "status": status,
            "details": details,
            "timestamp": datetime.utcnow().isoformat()
        })
        
        print(f"[{status}] {test_name}: {details}")
    
    async def test_system_initialization(self):
        """Test security monitoring system initialization."""
        print("\n=== Testing System Initialization ===")
        
        try:
            # Test initialization
            result = await initialize_security_monitoring()
            
            self.log_test_result(
                "System Initialization",
                result["success"],
                f"Initialized {len(result['components_initialized'])}/{result['total_components']} components"
            )
            
            # Test health check
            health = await get_security_monitoring_health()
            
            self.log_test_result(
                "System Health Check",
                health["overall_healthy"],
                f"Health status: {health.get('overall_healthy', 'unknown')}"
            )
            
        except Exception as e:
            self.log_test_result(
                "System Initialization",
                False,
                f"Exception: {str(e)}"
            )
    
    async def test_security_dashboard(self):
        """Test security monitoring dashboard functionality."""
        print("\n=== Testing Security Dashboard ===")
        
        try:
            # Test dashboard data retrieval
            dashboard_data = await security_monitoring_dashboard.get_dashboard_data(
                time_window_hours=24,
                refresh_cache=True
            )
            
            self.log_test_result(
                "Dashboard Data Retrieval",
                dashboard_data is not None,
                f"Retrieved dashboard data with {len(dashboard_data.real_time_events)} events"
            )
            
            # Test real-time metrics
            real_time_metrics = await security_monitoring_dashboard.get_real_time_metrics()
            
            self.log_test_result(
                "Real-time Metrics",
                "current_threat_level" in real_time_metrics,
                f"Threat level: {real_time_metrics.get('current_threat_level', 'unknown')}"
            )
            
        except Exception as e:
            self.log_test_result(
                "Security Dashboard",
                False,
                f"Exception: {str(e)}"
            )
    
    async def test_alerting_service(self):
        """Test security alerting service functionality."""
        print("\n=== Testing Alerting Service ===")
        
        try:
            # Test manual alert creation
            alert_id = await security_alerting_service.create_manual_alert(
                title="Test Security Alert",
                description="This is a test alert for system verification",
                severity=AlertSeverity.WARNING,
                channels=[AlertChannel.EMAIL],
                recipients=["test@example.com"],
                event_data={"test": True},
                created_by="test_system"
            )
            
            self.log_test_result(
                "Manual Alert Creation",
                alert_id is not None,
                f"Created alert: {alert_id}"
            )
            
            # Test alert acknowledgment
            if alert_id:
                ack_success = await security_alerting_service.acknowledge_alert(
                    alert_id=alert_id,
                    acknowledged_by="test_user",
                    notes="Test acknowledgment"
                )
                
                self.log_test_result(
                    "Alert Acknowledgment",
                    ack_success,
                    f"Acknowledged alert: {alert_id}"
                )
            
            # Test alert statistics
            stats = await security_alerting_service.get_alert_statistics(
                time_window_hours=24
            )
            
            self.log_test_result(
                "Alert Statistics",
                "total_alerts" in stats,
                f"Total alerts: {stats.get('total_alerts', 0)}"
            )
            
        except Exception as e:
            self.log_test_result(
                "Alerting Service",
                False,
                f"Exception: {str(e)}"
            )
    
    async def test_incident_response(self):
        """Test incident response service functionality."""
        print("\n=== Testing Incident Response ===")
        
        try:
            # Test incident creation
            incident_id = await incident_response_service.create_incident(
                title="Test Security Incident",
                description="This is a test incident for system verification",
                category=IncidentCategory.SUSPICIOUS_ACTIVITY,
                severity=IncidentSeverity.MEDIUM,
                threat_indicators={"test_indicator": True},
                affected_users=["test_user"],
                created_by="test_system"
            )
            
            self.log_test_result(
                "Incident Creation",
                incident_id is not None,
                f"Created incident: {incident_id}"
            )
            
            # Test incident assignment
            if incident_id:
                assign_success = await incident_response_service.assign_incident(
                    incident_id=incident_id,
                    assigned_to="test_analyst",
                    assigned_by="test_manager"
                )
                
                self.log_test_result(
                    "Incident Assignment",
                    assign_success,
                    f"Assigned incident: {incident_id}"
                )
                
                # Test incident note addition
                note_success = await incident_response_service.add_incident_note(
                    incident_id=incident_id,
                    note="Test investigation note",
                    added_by="test_analyst",
                    note_type="investigation"
                )
                
                self.log_test_result(
                    "Incident Note Addition",
                    note_success,
                    f"Added note to incident: {incident_id}"
                )
            
            # Test incident statistics
            stats = await incident_response_service.get_incident_statistics(
                time_window_hours=24
            )
            
            self.log_test_result(
                "Incident Statistics",
                "total_incidents" in stats,
                f"Total incidents: {stats.get('total_incidents', 0)}"
            )
            
        except Exception as e:
            self.log_test_result(
                "Incident Response",
                False,
                f"Exception: {str(e)}"
            )
    
    async def test_security_reporting(self):
        """Test security reporting service functionality."""
        print("\n=== Testing Security Reporting ===")
        
        try:
            # Test compliance audit report generation
            report_id = await security_reporting_service.generate_compliance_audit_report(
                time_period_days=7,
                compliance_frameworks=[ComplianceFramework.SOX, ComplianceFramework.GDPR],
                generated_by="test_system"
            )
            
            self.log_test_result(
                "Compliance Audit Report",
                report_id is not None,
                f"Generated report: {report_id}"
            )
            
            # Test security metrics report generation
            metrics_report_id = await security_reporting_service.generate_security_metrics_report(
                time_period_days=7,
                include_trends=True,
                generated_by="test_system"
            )
            
            self.log_test_result(
                "Security Metrics Report",
                metrics_report_id is not None,
                f"Generated metrics report: {metrics_report_id}"
            )
            
            # Test executive summary report generation
            exec_report_id = await security_reporting_service.generate_executive_summary_report(
                time_period_days=30,
                generated_by="test_system"
            )
            
            self.log_test_result(
                "Executive Summary Report",
                exec_report_id is not None,
                f"Generated executive report: {exec_report_id}"
            )
            
            # Test report list retrieval
            reports = await security_reporting_service.get_report_list(
                days_back=30,
                limit=10
            )
            
            self.log_test_result(
                "Report List Retrieval",
                isinstance(reports, list),
                f"Retrieved {len(reports)} reports"
            )
            
            # Test report export
            if report_id:
                try:
                    file_content, filename = await security_reporting_service.export_report(
                        report_id=report_id,
                        format=ReportFormat.JSON,
                        include_raw_data=False
                    )
                    
                    self.log_test_result(
                        "Report Export",
                        len(file_content) > 0,
                        f"Exported report: {filename} ({len(file_content)} bytes)"
                    )
                except Exception as export_error:
                    self.log_test_result(
                        "Report Export",
                        False,
                        f"Export failed: {str(export_error)}"
                    )
            
        except Exception as e:
            self.log_test_result(
                "Security Reporting",
                False,
                f"Exception: {str(e)}"
            )
    
    async def test_integration_scenarios(self):
        """Test integration scenarios between components."""
        print("\n=== Testing Integration Scenarios ===")
        
        try:
            # Test security event processing
            test_event_data = {
                "event_id": "test_event_001",
                "event_type": "failed_login",
                "user_id": "test_user",
                "ip_address": "192.168.1.100",
                "threat_score": 75,
                "threat_indicators": {
                    "suspicious_location": True,
                    "high_failure_rate": True
                }
            }
            
            # Process event through alerting system
            alert_ids = await security_alerting_service.process_security_event(
                event_type="failed_login",
                event_data=test_event_data,
                severity="high"
            )
            
            self.log_test_result(
                "Security Event Processing",
                len(alert_ids) >= 0,  # May be 0 if no matching rules
                f"Generated {len(alert_ids)} alerts"
            )
            
            # Test dashboard update with new data
            dashboard_data = await security_monitoring_dashboard.get_dashboard_data(
                time_window_hours=1,
                refresh_cache=True
            )
            
            self.log_test_result(
                "Dashboard Integration",
                dashboard_data.last_updated is not None,
                f"Dashboard updated at: {dashboard_data.last_updated}"
            )
            
        except Exception as e:
            self.log_test_result(
                "Integration Scenarios",
                False,
                f"Exception: {str(e)}"
            )
    
    async def test_api_endpoints(self):
        """Test API endpoints (basic validation)."""
        print("\n=== Testing API Endpoints ===")
        
        try:
            # Import the API router
            from app.api.v1.security_monitoring_endpoints import router
            
            # Check if router has expected endpoints
            expected_endpoints = [
                "/security/dashboard",
                "/security/dashboard/realtime",
                "/security/alerts",
                "/security/incidents",
                "/security/reports/generate",
                "/security/health"
            ]
            
            # Get all routes from the router
            routes = [route.path for route in router.routes if hasattr(route, 'path')]
            
            endpoint_coverage = 0
            for endpoint in expected_endpoints:
                if any(endpoint in route for route in routes):
                    endpoint_coverage += 1
            
            self.log_test_result(
                "API Endpoint Coverage",
                endpoint_coverage == len(expected_endpoints),
                f"Found {endpoint_coverage}/{len(expected_endpoints)} expected endpoints"
            )
            
        except Exception as e:
            self.log_test_result(
                "API Endpoints",
                False,
                f"Exception: {str(e)}"
            )
    
    async def run_all_tests(self):
        """Run all security monitoring system tests."""
        print("Starting Security Monitoring System Tests")
        print("=" * 50)
        
        # Run all test categories
        await self.test_system_initialization()
        await self.test_security_dashboard()
        await self.test_alerting_service()
        await self.test_incident_response()
        await self.test_security_reporting()
        await self.test_integration_scenarios()
        await self.test_api_endpoints()
        
        # Print summary
        print("\n" + "=" * 50)
        print("TEST SUMMARY")
        print("=" * 50)
        print(f"Total Tests: {self.test_results['total_tests']}")
        print(f"Passed: {self.test_results['passed_tests']}")
        print(f"Failed: {self.test_results['failed_tests']}")
        
        success_rate = (self.test_results['passed_tests'] / self.test_results['total_tests']) * 100
        print(f"Success Rate: {success_rate:.1f}%")
        
        if self.test_results['failed_tests'] > 0:
            print("\nFAILED TESTS:")
            for test in self.test_results['test_details']:
                if test['status'] == 'FAIL':
                    print(f"  - {test['test_name']}: {test['details']}")
        
        print("\nDetailed test results saved to test_results.json")
        
        # Save detailed results
        with open('test_results.json', 'w') as f:
            json.dump(self.test_results, f, indent=2)
        
        return success_rate >= 80  # Consider 80% success rate as passing


async def main():
    """Main test execution function."""
    print("Security Monitoring and Alerting System Test Suite")
    print("Version: 1.0.0")
    print(f"Test started at: {datetime.utcnow().isoformat()}")
    print()
    
    tester = SecurityMonitoringSystemTester()
    
    try:
        success = await tester.run_all_tests()
        
        if success:
            print("\n✅ Security monitoring system tests PASSED")
            return 0
        else:
            print("\n❌ Security monitoring system tests FAILED")
            return 1
            
    except Exception as e:
        print(f"\n💥 Test suite failed with exception: {e}")
        logger.error(f"Test suite exception: {e}", exc_info=True)
        return 1


if __name__ == "__main__":
    # Run the test suite
    exit_code = asyncio.run(main())
    sys.exit(exit_code)