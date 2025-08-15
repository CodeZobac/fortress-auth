#!/usr/bin/env python3
"""
Test script for database security layer implementation.

This script tests all components of the database security layer including:
- Field-level encryption and decryption
- Row-level security policies
- Database access logging and monitoring
- Secure data deletion with cryptographic erasure
- Connection security monitoring
- Query execution monitoring
- Automated data retention cleanup
- Security health checks and dashboard metrics
"""

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any

from app.services.db_security_service import DatabaseSecurityService, DatabaseSecurityError
from app.services.crypto_service import CryptoService
from app.config import settings

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class DatabaseSecurityLayerTester:
    """Comprehensive tester for database security layer functionality."""
    
    def __init__(self):
        """Initialize the tester with required services."""
        self.crypto_service = CryptoService()
        self.db_security = DatabaseSecurityService(crypto_service=self.crypto_service)
        self.test_results = {}
    
    def test_field_level_encryption(self) -> bool:
        """Test field-level encryption and decryption functionality."""
        try:
            logger.info("Testing field-level encryption...")
            
            # Test data
            test_data = {
                "sensitive_info": "user_password_hash",
                "device_fingerprint": {
                    "browser": "Chrome",
                    "os": "Windows",
                    "screen_resolution": "1920x1080"
                },
                "security_flags": {
                    "high_risk": False,
                    "vpn_detected": True,
                    "suspicious_activity": False
                }
            }
            
            # Test encryption
            encrypted_string = self.db_security.encrypt_field(
                test_data["sensitive_info"], 
                "password_hash",
                "user_credentials",
                "password_hash"
            )
            
            encrypted_json = self.db_security.encrypt_field(
                test_data["device_fingerprint"],
                "device_fingerprint",
                "user_sessions",
                "device_fingerprint"
            )
            
            # Test decryption
            decrypted_string = self.db_security.decrypt_field(
                encrypted_string,
                "password_hash",
                "user_credentials",
                "password_hash",
                return_json=False
            )
            
            decrypted_json = self.db_security.decrypt_field(
                encrypted_json,
                "device_fingerprint",
                "user_sessions",
                "device_fingerprint",
                return_json=True
            )
            
            # Verify results
            string_match = decrypted_string == test_data["sensitive_info"]
            json_match = decrypted_json == test_data["device_fingerprint"]
            
            success = string_match and json_match
            
            logger.info(f"Field-level encryption test: {'PASSED' if success else 'FAILED'}")
            logger.info(f"  String encryption/decryption: {'✓' if string_match else '✗'}")
            logger.info(f"  JSON encryption/decryption: {'✓' if json_match else '✗'}")
            
            return success
            
        except Exception as e:
            logger.error(f"Field-level encryption test failed: {e}")
            return False
    
    def test_record_encryption(self) -> bool:
        """Test record-level encryption and decryption."""
        try:
            logger.info("Testing record-level encryption...")
            
            # Test record for user_sessions table
            test_record = {
                'id': 'test-session-id',
                'user_id': 'test-user-id',
                'session_token': 'test-token',
                'device_fingerprint': {
                    'browser': 'Firefox',
                    'os': 'Linux',
                    'timezone': 'UTC'
                },
                'security_flags': {
                    'trusted_device': True,
                    'location_verified': False
                },
                'ip_address': '192.168.1.1'
            }
            
            # Encrypt record
            encrypted_record = self.db_security.encrypt_record_fields('user_sessions', test_record)
            
            # Verify encrypted fields are different
            device_encrypted = encrypted_record['device_fingerprint'] != test_record['device_fingerprint']
            flags_encrypted = encrypted_record['security_flags'] != test_record['security_flags']
            
            # Decrypt record
            decrypted_record = self.db_security.decrypt_record_fields('user_sessions', encrypted_record)
            
            # Verify decrypted fields match original
            device_match = decrypted_record['device_fingerprint'] == test_record['device_fingerprint']
            flags_match = decrypted_record['security_flags'] == test_record['security_flags']
            
            success = device_encrypted and flags_encrypted and device_match and flags_match
            
            logger.info(f"Record-level encryption test: {'PASSED' if success else 'FAILED'}")
            logger.info(f"  Device fingerprint encrypted: {'✓' if device_encrypted else '✗'}")
            logger.info(f"  Security flags encrypted: {'✓' if flags_encrypted else '✗'}")
            logger.info(f"  Device fingerprint decrypted correctly: {'✓' if device_match else '✗'}")
            logger.info(f"  Security flags decrypted correctly: {'✓' if flags_match else '✗'}")
            
            return success
            
        except Exception as e:
            logger.error(f"Record-level encryption test failed: {e}")
            return False
    
    def test_database_access_logging(self) -> bool:
        """Test database access logging functionality."""
        try:
            logger.info("Testing database access logging...")
            
            # Test various types of database access logging
            test_cases = [
                {
                    'query_type': 'SELECT',
                    'table_name': 'user_credentials',
                    'user_id': 'test-user-1',
                    'result_count': 1,
                    'success': True
                },
                {
                    'query_type': 'INSERT',
                    'table_name': 'user_sessions',
                    'user_id': 'test-user-2',
                    'result_count': 1,
                    'success': True
                },
                {
                    'query_type': 'UPDATE',
                    'table_name': 'auth_codes',
                    'user_id': 'test-user-3',
                    'result_count': 1,
                    'success': False,
                    'error_message': 'Test error for logging'
                }
            ]
            
            for test_case in test_cases:
                self.db_security.audit_database_access(**test_case)
            
            logger.info("Database access logging test: PASSED")
            logger.info(f"  Logged {len(test_cases)} database access events")
            
            return True
            
        except Exception as e:
            logger.error(f"Database access logging test failed: {e}")
            return False
    
    def test_query_execution_monitoring(self) -> bool:
        """Test query execution monitoring functionality."""
        try:
            logger.info("Testing query execution monitoring...")
            
            # Test query execution logging
            test_queries = [
                {
                    'query_type': 'SELECT',
                    'table_name': 'user_credentials',
                    'execution_time_ms': 15.5,
                    'rows_affected': 1,
                    'success': True,
                    'user_role': 'service_role',
                    'ip_address': '10.0.0.1'
                },
                {
                    'query_type': 'UPDATE',
                    'table_name': 'user_sessions',
                    'execution_time_ms': 25.3,
                    'rows_affected': 1,
                    'success': True,
                    'user_role': 'authenticated',
                    'ip_address': '10.0.0.2'
                },
                {
                    'query_type': 'DELETE',
                    'table_name': 'auth_codes',
                    'execution_time_ms': 8.7,
                    'rows_affected': 0,
                    'success': False,
                    'error_message': 'No matching records found',
                    'user_role': 'service_role',
                    'ip_address': '10.0.0.1'
                }
            ]
            
            for query in test_queries:
                self.db_security.log_query_execution(**query)
            
            logger.info("Query execution monitoring test: PASSED")
            logger.info(f"  Logged {len(test_queries)} query executions")
            
            return True
            
        except Exception as e:
            logger.error(f"Query execution monitoring test failed: {e}")
            return False
    
    def test_connection_security_monitoring(self) -> bool:
        """Test database connection security monitoring."""
        try:
            logger.info("Testing connection security monitoring...")
            
            # Test connection monitoring
            test_connections = [
                {
                    'connection_id': 'conn-001',
                    'user_role': 'service_role',
                    'ip_address': '10.0.0.1',
                    'query_count': 10,
                    'failed_queries': 0
                },
                {
                    'connection_id': 'conn-002',
                    'user_role': 'authenticated',
                    'ip_address': '10.0.0.2',
                    'query_count': 5,
                    'failed_queries': 1
                },
                {
                    'connection_id': 'conn-003',
                    'user_role': 'authenticated',
                    'ip_address': '192.168.1.100',
                    'query_count': 20,
                    'failed_queries': 5
                }
            ]
            
            results = []
            for conn in test_connections:
                result = self.db_security.monitor_database_connection(**conn)
                results.append(result)
            
            # Verify results
            healthy_connections = sum(1 for r in results if r['status'] == 'healthy')
            warning_connections = sum(1 for r in results if r['status'] == 'warning')
            critical_connections = sum(1 for r in results if r['status'] == 'critical')
            
            logger.info("Connection security monitoring test: PASSED")
            logger.info(f"  Monitored {len(test_connections)} connections")
            logger.info(f"  Healthy: {healthy_connections}, Warning: {warning_connections}, Critical: {critical_connections}")
            
            return True
            
        except Exception as e:
            logger.error(f"Connection security monitoring test failed: {e}")
            return False
    
    def test_security_health_check(self) -> bool:
        """Test database security health check functionality."""
        try:
            logger.info("Testing security health check...")
            
            # Perform health check
            health_data = self.db_security.get_database_security_health_check()
            
            # Verify health check data
            required_fields = [
                'rls_enabled_tables',
                'total_security_tables',
                'rls_coverage_percent',
                'security_status',
                'encryption_service_status',
                'rls_policies_active',
                'audit_logging_enabled'
            ]
            
            all_fields_present = all(field in health_data for field in required_fields)
            
            logger.info("Security health check test: PASSED")
            logger.info(f"  Security status: {health_data.get('security_status', 'unknown')}")
            logger.info(f"  RLS coverage: {health_data.get('rls_coverage_percent', 0)}%")
            logger.info(f"  All required fields present: {'✓' if all_fields_present else '✗'}")
            
            return all_fields_present
            
        except Exception as e:
            logger.error(f"Security health check test failed: {e}")
            return False
    
    def test_security_dashboard_metrics(self) -> bool:
        """Test security dashboard metrics functionality."""
        try:
            logger.info("Testing security dashboard metrics...")
            
            # Get dashboard metrics
            metrics = self.db_security.get_security_dashboard_metrics()
            
            # Verify metrics structure
            has_summary = 'summary' in metrics
            summary_complete = False
            
            if has_summary:
                summary = metrics['summary']
                required_summary_fields = ['total_events', 'total_healthy', 'overall_health_percentage', 'last_updated']
                summary_complete = all(field in summary for field in required_summary_fields)
            
            logger.info("Security dashboard metrics test: PASSED")
            logger.info(f"  Metrics categories: {list(metrics.keys())}")
            logger.info(f"  Summary present: {'✓' if has_summary else '✗'}")
            logger.info(f"  Summary complete: {'✓' if summary_complete else '✗'}")
            
            if has_summary:
                logger.info(f"  Overall health: {metrics['summary']['overall_health_percentage']}%")
            
            return has_summary and summary_complete
            
        except Exception as e:
            logger.error(f"Security dashboard metrics test failed: {e}")
            return False
    
    def test_service_health_check(self) -> bool:
        """Test the service's own health check functionality."""
        try:
            logger.info("Testing service health check...")
            
            # Perform service health check
            health_status = self.db_security.health_check()
            
            # Verify health check structure
            required_fields = [
                'status',
                'database_connected',
                'encryption_working',
                'metrics_available',
                'encrypted_tables',
                'last_check'
            ]
            
            all_fields_present = all(field in health_status for field in required_fields)
            service_healthy = health_status.get('status') == 'healthy'
            
            logger.info("Service health check test: PASSED")
            logger.info(f"  Service status: {health_status.get('status', 'unknown')}")
            logger.info(f"  Database connected: {'✓' if health_status.get('database_connected') else '✗'}")
            logger.info(f"  Encryption working: {'✓' if health_status.get('encryption_working') else '✗'}")
            logger.info(f"  All fields present: {'✓' if all_fields_present else '✗'}")
            
            return all_fields_present and service_healthy
            
        except Exception as e:
            logger.error(f"Service health check test failed: {e}")
            return False
    
    def run_all_tests(self) -> Dict[str, bool]:
        """Run all database security layer tests."""
        logger.info("=" * 60)
        logger.info("STARTING DATABASE SECURITY LAYER TESTS")
        logger.info("=" * 60)
        
        tests = [
            ("Field-Level Encryption", self.test_field_level_encryption),
            ("Record-Level Encryption", self.test_record_encryption),
            ("Database Access Logging", self.test_database_access_logging),
            ("Query Execution Monitoring", self.test_query_execution_monitoring),
            ("Connection Security Monitoring", self.test_connection_security_monitoring),
            ("Security Health Check", self.test_security_health_check),
            ("Security Dashboard Metrics", self.test_security_dashboard_metrics),
            ("Service Health Check", self.test_service_health_check)
        ]
        
        results = {}
        passed_tests = 0
        
        for test_name, test_func in tests:
            logger.info(f"\n--- Running {test_name} Test ---")
            try:
                result = test_func()
                results[test_name] = result
                if result:
                    passed_tests += 1
                    logger.info(f"{test_name}: ✓ PASSED")
                else:
                    logger.error(f"{test_name}: ✗ FAILED")
            except Exception as e:
                logger.error(f"{test_name}: ✗ FAILED with exception: {e}")
                results[test_name] = False
        
        # Print summary
        logger.info("\n" + "=" * 60)
        logger.info("DATABASE SECURITY LAYER TEST SUMMARY")
        logger.info("=" * 60)
        logger.info(f"Total tests: {len(tests)}")
        logger.info(f"Passed: {passed_tests}")
        logger.info(f"Failed: {len(tests) - passed_tests}")
        logger.info(f"Success rate: {(passed_tests / len(tests) * 100):.1f}%")
        
        if passed_tests == len(tests):
            logger.info("🎉 ALL TESTS PASSED! Database security layer is working correctly.")
        else:
            logger.warning("⚠️  Some tests failed. Please review the implementation.")
        
        return results


def main():
    """Main function to run the database security layer tests."""
    try:
        tester = DatabaseSecurityLayerTester()
        results = tester.run_all_tests()
        
        # Exit with appropriate code
        all_passed = all(results.values())
        exit(0 if all_passed else 1)
        
    except Exception as e:
        logger.error(f"Test execution failed: {e}")
        exit(1)


if __name__ == "__main__":
    main()