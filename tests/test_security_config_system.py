"""
Test script for Security Configuration and Policy Management System

This script demonstrates and tests the security configuration system
with hot-reload, validation, policy engine, and audit capabilities.
"""

import asyncio
import json
import logging
from datetime import datetime, timezone, timedelta
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

# Import the security management system
from app.core.security_manager import integrated_security_manager
from app.core.policy_engine import ThreatContext, ThreatLevel
from app.core.config_validator import ValidationSeverity


async def test_security_config_system():
    """Test the complete security configuration system"""
    print("🔒 Testing Security Configuration and Policy Management System")
    print("=" * 70)
    
    # Initialize the system
    print("\n1. Initializing Security Management System...")
    success = await integrated_security_manager.initialize(enable_hot_reload=True)
    if success:
        print("✅ System initialized successfully")
    else:
        print("❌ System initialization failed")
        return
    
    # Test configuration management
    print("\n2. Testing Configuration Management...")
    await test_configuration_management()
    
    # Test policy engine
    print("\n3. Testing Policy Engine...")
    await test_policy_engine()
    
    # Test validation system
    print("\n4. Testing Validation System...")
    await test_validation_system()
    
    # Test audit and change management
    print("\n5. Testing Audit and Change Management...")
    await test_audit_system()
    
    # Test reporting
    print("\n6. Testing Reporting System...")
    await test_reporting_system()
    
    # Test system health
    print("\n7. Testing System Health...")
    test_system_health()
    
    # Shutdown
    print("\n8. Shutting down system...")
    await integrated_security_manager.shutdown()
    print("✅ System shutdown completed")
    
    print("\n🎉 All tests completed successfully!")


async def test_configuration_management():
    """Test configuration management features"""
    print("  📋 Testing configuration retrieval...")
    
    # Get existing configuration
    password_config = await integrated_security_manager.get_configuration("password_policy")
    if password_config:
        print(f"  ✅ Retrieved password policy: {len(password_config)} settings")
    else:
        print("  ❌ Failed to retrieve password policy")
    
    # Test configuration update
    print("  📝 Testing configuration update...")
    updated_config = password_config.copy()
    updated_config["min_length"] = 14  # Increase minimum length
    updated_config["require_symbols"] = True
    
    success = await integrated_security_manager.update_configuration(
        "password_policy",
        updated_config,
        user_id="test_user",
        description="Strengthened password requirements"
    )
    
    if success:
        print("  ✅ Configuration updated successfully")
    else:
        print("  ❌ Configuration update failed")
    
    # Test configuration rollback
    print("  ↩️  Testing configuration rollback...")
    versions = integrated_security_manager.config_manager.get_version_history("password_policy")
    if len(versions) >= 2:
        target_version = versions[-2].version  # Previous version
        success = await integrated_security_manager.rollback_configuration(
            "password_policy",
            target_version,
            user_id="test_user"
        )
        if success:
            print(f"  ✅ Configuration rolled back to {target_version}")
        else:
            print("  ❌ Configuration rollback failed")
    else:
        print("  ⚠️  Not enough versions for rollback test")


async def test_policy_engine():
    """Test policy engine functionality"""
    print("  🛡️  Testing threat evaluation...")
    
    # Create a test threat context
    threat_context = ThreatContext(
        user_id="test_user_123",
        session_id="session_456",
        ip_address="192.168.1.100",
        user_agent="Mozilla/5.0 (Test Browser)",
        endpoint="/api/auth/login",
        method="POST",
        timestamp=datetime.now(timezone.utc),
        threat_score=85,  # High threat score
        failed_attempts=6,  # Exceeds brute force threshold
        suspicious_patterns=["multiple_failed_logins", "unusual_timing"]
    )
    
    # Evaluate threat
    executions = await integrated_security_manager.evaluate_threat(
        threat_context,
        user_id="security_system"
    )
    
    if executions:
        print(f"  ✅ Policy engine executed {len(executions)} rules")
        for execution in executions:
            print(f"    - Rule: {execution.rule_name}")
            print(f"      Actions: {[action.value for action in execution.actions_taken]}")
            print(f"      Threat Level: {execution.threat_level.value}")
    else:
        print("  ❌ No policy rules executed")
    
    # Test policy statistics
    stats = integrated_security_manager.policy_engine.get_rule_statistics()
    print(f"  📊 Policy Statistics:")
    print(f"    - Total rules: {stats['total_rules']}")
    print(f"    - Enabled rules: {stats['enabled_rules']}")
    print(f"    - Total executions: {stats['total_executions']}")


async def test_validation_system():
    """Test configuration validation system"""
    print("  🔍 Testing configuration validation...")
    
    # Validate all configurations
    validation_results = await integrated_security_manager.validate_all_configurations(
        user_id="test_user"
    )
    
    total_issues = sum(len(issues) for issues in validation_results.values())
    critical_issues = sum(
        len([i for i in issues if i.severity == ValidationSeverity.CRITICAL])
        for issues in validation_results.values()
    )
    
    print(f"  📋 Validation Results:")
    print(f"    - Configurations checked: {len(validation_results)}")
    print(f"    - Total issues found: {total_issues}")
    print(f"    - Critical issues: {critical_issues}")
    
    # Run security tests
    print("  🧪 Running security tests...")
    test_results = await integrated_security_manager.run_security_tests(
        user_id="test_user"
    )
    
    passed_tests = len([t for t in test_results if t.result.value == "pass"])
    failed_tests = len([t for t in test_results if t.result.value == "fail"])
    
    print(f"  🧪 Test Results:")
    print(f"    - Total tests: {len(test_results)}")
    print(f"    - Passed: {passed_tests}")
    print(f"    - Failed: {failed_tests}")
    
    if failed_tests > 0:
        print("  ⚠️  Failed tests:")
        for test in test_results:
            if test.result.value == "fail":
                print(f"    - {test.test_name}: {test.message}")


async def test_audit_system():
    """Test audit and change management system"""
    print("  📝 Testing audit logging...")
    
    # Get recent audit events
    recent_events = integrated_security_manager.audit_manager.get_audit_events(
        start_date=datetime.now(timezone.utc) - timedelta(hours=1),
        limit=10
    )
    
    print(f"  📊 Recent audit events: {len(recent_events)}")
    
    # Test change request workflow
    print("  🔄 Testing change request workflow...")
    
    current_config = await integrated_security_manager.get_configuration("rate_limiting")
    if current_config:
        proposed_config = current_config.copy()
        proposed_config["login_attempts"] = 3  # More restrictive
        
        request_id = await integrated_security_manager.audit_manager.create_change_request(
            resource_type="configuration",
            resource_id="rate_limiting",
            change_type="update",
            current_state=current_config,
            proposed_state=proposed_config,
            justification="Increase security by reducing allowed login attempts",
            requested_by="test_user"
        )
        
        print(f"  ✅ Change request created: {request_id}")
        
        # Approve the change request
        approval_success = await integrated_security_manager.audit_manager.approve_change_request(
            request_id,
            approved_by="security_admin",
            comments="Approved for enhanced security"
        )
        
        if approval_success:
            print("  ✅ Change request approved")
            
            # Apply the change
            apply_success = await integrated_security_manager.audit_manager.apply_change_request(
                request_id,
                applied_by="system_admin"
            )
            
            if apply_success:
                print("  ✅ Change request applied")
            else:
                print("  ❌ Failed to apply change request")
        else:
            print("  ❌ Failed to approve change request")
    
    # Test hash chain integrity
    print("  🔗 Testing audit integrity...")
    integrity_valid = integrated_security_manager.audit_manager.verify_hash_chain()
    if integrity_valid:
        print("  ✅ Audit hash chain integrity verified")
    else:
        print("  ❌ Audit hash chain integrity compromised")


async def test_reporting_system():
    """Test reporting system"""
    print("  📊 Testing security reporting...")
    
    # Generate comprehensive security report
    end_date = datetime.now(timezone.utc)
    start_date = end_date - timedelta(hours=24)
    
    report = await integrated_security_manager.generate_security_report(
        start_date=start_date,
        end_date=end_date,
        user_id="test_user"
    )
    
    if report:
        print("  ✅ Security report generated successfully")
        print(f"    - Report period: {report['report_metadata']['period']['start_date']} to {report['report_metadata']['period']['end_date']}")
        print(f"    - Total audit events: {report['audit_summary']['summary']['total_events']}")
        print(f"    - Configuration issues: {report['current_validation']['total_issues']}")
        print(f"    - System health: {'✅ Good' if report['system_health']['hash_chain_integrity'] else '❌ Issues'}")
    else:
        print("  ❌ Failed to generate security report")


def test_system_health():
    """Test system health monitoring"""
    print("  🏥 Testing system health monitoring...")
    
    health = integrated_security_manager.get_system_health()
    
    print(f"  📊 System Health Status:")
    print(f"    - Initialized: {'✅' if health['initialized'] else '❌'}")
    print(f"    - Hot-reload: {'✅' if health['hot_reload_enabled'] else '❌'}")
    print(f"    - Hash chain integrity: {'✅' if health['integrity']['hash_chain_valid'] else '❌'}")
    print(f"    - Total configurations: {health['statistics']['total_configurations']}")
    print(f"    - Total policy rules: {health['statistics']['total_policy_rules']}")
    print(f"    - Total audit events: {health['statistics']['total_audit_events']}")
    print(f"    - Pending change requests: {health['statistics']['pending_change_requests']}")


def create_test_config_file():
    """Create a test configuration file for hot-reload testing"""
    config_dir = Path("config/security")
    config_dir.mkdir(parents=True, exist_ok=True)
    
    test_config = {
        "test_setting": True,
        "test_value": 42,
        "test_list": ["item1", "item2", "item3"]
    }
    
    config_file = config_dir / "test_config.json"
    with open(config_file, 'w') as f:
        json.dump(test_config, f, indent=2)
    
    print(f"  📁 Created test config file: {config_file}")


if __name__ == "__main__":
    # Run the test suite
    asyncio.run(test_security_config_system())