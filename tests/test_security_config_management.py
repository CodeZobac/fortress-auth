"""
Comprehensive test script for security configuration and policy management.

This script tests all components of the security configuration management system
including configuration service, policy engine, validator, and versioning.
"""

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Import services
from app.services.security_config_service import SecurityConfigService
from app.services.security_policy_engine import (
    SecurityPolicyEngine, PolicyRule, PolicyContext, PolicyAction, PolicySeverity
)
from app.services.security_config_validator import SecurityConfigValidator, TestCase
from app.services.security_config_versioning import SecurityConfigVersioning
from app.services.audit_logger import AuditLogger


class SecurityConfigManagementTester:
    """Comprehensive tester for security configuration management system."""
    
    def __init__(self):
        """Initialize the tester with all services."""
        self.config_service = SecurityConfigService()
        self.policy_engine = SecurityPolicyEngine(self.config_service)
        self.validator = SecurityConfigValidator(self.config_service)
        self.versioning = SecurityConfigVersioning(self.config_service)
        self.audit_logger = AuditLogger()
        
        logger.info("SecurityConfigManagementTester initialized")
    
    async def test_configuration_service(self) -> Dict[str, Any]:
        """Test the security configuration service."""
        logger.info("Testing Security Configuration Service...")
        
        results = {
            "test_name": "Security Configuration Service",
            "tests": [],
            "passed": 0,
            "failed": 0
        }
        
        # Test 1: Get service info
        try:
            service_info = self.config_service.get_service_info()
            results["tests"].append({
                "name": "Get Service Info",
                "passed": service_info["status"] == "operational",
                "details": service_info
            })
            if service_info["status"] == "operational":
                results["passed"] += 1
            else:
                results["failed"] += 1
        except Exception as e:
            results["tests"].append({
                "name": "Get Service Info",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 2: Set and get configuration
        try:
            test_config = {
                "test_setting": "test_value",
                "numeric_setting": 42,
                "boolean_setting": True
            }
            
            # Set configuration
            import uuid
            test_user_id = str(uuid.uuid4())
            
            set_success = self.config_service.set_config(
                "test_config",
                test_config,
                updated_by=test_user_id
            )
            
            # Get configuration
            retrieved_config = self.config_service.get_config("test_config")
            
            config_matches = retrieved_config == test_config
            
            results["tests"].append({
                "name": "Set and Get Configuration",
                "passed": set_success and config_matches,
                "details": {
                    "set_success": set_success,
                    "config_matches": config_matches,
                    "original": test_config,
                    "retrieved": retrieved_config
                }
            })
            
            if set_success and config_matches:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Set and Get Configuration",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 3: Get all configurations
        try:
            all_configs = self.config_service.get_all_configs(include_defaults=True)
            has_configs = len(all_configs) > 0
            
            results["tests"].append({
                "name": "Get All Configurations",
                "passed": has_configs,
                "details": {
                    "config_count": len(all_configs),
                    "config_keys": list(all_configs.keys())
                }
            })
            
            if has_configs:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Get All Configurations",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 4: Cache functionality
        try:
            # Test cache reload
            cache_count = self.config_service.reload_cache()
            cache_reloaded = cache_count >= 0
            
            results["tests"].append({
                "name": "Cache Functionality",
                "passed": cache_reloaded,
                "details": {
                    "cache_count": cache_count
                }
            })
            
            if cache_reloaded:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Cache Functionality",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        logger.info(f"Configuration Service Tests: {results['passed']}/{results['passed'] + results['failed']} passed")
        return results
    
    async def test_policy_engine(self) -> Dict[str, Any]:
        """Test the security policy engine."""
        logger.info("Testing Security Policy Engine...")
        
        results = {
            "test_name": "Security Policy Engine",
            "tests": [],
            "passed": 0,
            "failed": 0
        }
        
        # Test 1: Load policies
        try:
            policies = self.policy_engine.load_policies(force_reload=True)
            has_policies = len(policies) > 0
            
            results["tests"].append({
                "name": "Load Policies",
                "passed": has_policies,
                "details": {
                    "policy_count": len(policies),
                    "policy_ids": [p.id for p in policies]
                }
            })
            
            if has_policies:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Load Policies",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 2: Policy evaluation
        try:
            # Create test context
            context = PolicyContext(
                user_id="test_user",
                ip_address="192.168.1.100",
                threat_score=85,  # High threat score to trigger policies
                request_path="/admin/users",
                additional_data={"failed_attempts": 5}
            )
            
            # Evaluate policies
            policy_results = self.policy_engine.evaluate_policies(context)
            primary_action = self.policy_engine.get_primary_action(context)
            
            has_results = len(policy_results) > 0
            has_primary = primary_action is not None
            
            results["tests"].append({
                "name": "Policy Evaluation",
                "passed": has_results,
                "details": {
                    "result_count": len(policy_results),
                    "has_primary_action": has_primary,
                    "primary_action": primary_action.action.value if primary_action else None,
                    "triggered_rules": [r.rule_id for r in policy_results]
                }
            })
            
            if has_results:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Policy Evaluation",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 3: Add custom policy rule
        try:
            test_rule = PolicyRule(
                id="test_rule_001",
                name="Test Rule",
                description="Test rule for validation",
                condition='{"threat_score": {"$gte": 50}}',
                action=PolicyAction.CHALLENGE,
                severity=PolicySeverity.MEDIUM,
                priority=50
            )
            
            # Validate rule
            validation_result = self.policy_engine.validate_policy_rule(test_rule)
            rule_valid = validation_result['valid']
            
            # Add rule if valid
            add_success = False
            if rule_valid:
                import uuid
                test_user_id = str(uuid.uuid4())
                add_success = self.policy_engine.add_policy_rule(test_rule, updated_by=test_user_id)
            
            results["tests"].append({
                "name": "Add Custom Policy Rule",
                "passed": rule_valid and add_success,
                "details": {
                    "rule_valid": rule_valid,
                    "add_success": add_success,
                    "validation_result": validation_result
                }
            })
            
            if rule_valid and add_success:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Add Custom Policy Rule",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 4: Engine status
        try:
            engine_status = self.policy_engine.get_engine_status()
            status_operational = engine_status["status"] == "operational"
            
            results["tests"].append({
                "name": "Engine Status",
                "passed": status_operational,
                "details": engine_status
            })
            
            if status_operational:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Engine Status",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 5: Hot reload
        try:
            reload_success = self.policy_engine.hot_reload_policies()
            
            results["tests"].append({
                "name": "Hot Reload Policies",
                "passed": reload_success,
                "details": {
                    "reload_success": reload_success
                }
            })
            
            if reload_success:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Hot Reload Policies",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        logger.info(f"Policy Engine Tests: {results['passed']}/{results['passed'] + results['failed']} passed")
        return results
    
    async def test_configuration_validator(self) -> Dict[str, Any]:
        """Test the security configuration validator."""
        logger.info("Testing Security Configuration Validator...")
        
        results = {
            "test_name": "Security Configuration Validator",
            "tests": [],
            "passed": 0,
            "failed": 0
        }
        
        # Test 1: Schema validation
        try:
            valid_config = {
                "min_length": 12,
                "require_uppercase": True,
                "require_lowercase": True,
                "require_numbers": True,
                "require_symbols": True
            }
            
            schema_result = self.validator.validate_schema("password_policy", valid_config)
            schema_valid = schema_result.valid
            
            results["tests"].append({
                "name": "Schema Validation",
                "passed": schema_valid,
                "details": {
                    "config_key": "password_policy",
                    "valid": schema_result.valid,
                    "message": schema_result.message,
                    "severity": schema_result.severity.value
                }
            })
            
            if schema_valid:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Schema Validation",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 2: Business logic validation
        try:
            test_config = {
                "min_length": 8,
                "require_uppercase": True,
                "require_lowercase": True,
                "require_numbers": True,
                "require_symbols": False,
                "max_age_days": 90
            }
            
            business_results = self.validator.validate_business_logic("password_policy", test_config)
            has_business_results = len(business_results) > 0
            
            results["tests"].append({
                "name": "Business Logic Validation",
                "passed": has_business_results,
                "details": {
                    "result_count": len(business_results),
                    "results": [
                        {
                            "valid": r.valid,
                            "severity": r.severity.value,
                            "message": r.message
                        }
                        for r in business_results
                    ]
                }
            })
            
            if has_business_results:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Business Logic Validation",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 3: Run test suite
        try:
            test_suite_results = self.validator.run_all_test_cases()
            suite_success = test_suite_results["failed"] == 0
            
            results["tests"].append({
                "name": "Run Test Suite",
                "passed": suite_success,
                "details": {
                    "total_tests": test_suite_results["total_tests"],
                    "passed": test_suite_results["passed"],
                    "failed": test_suite_results["failed"],
                    "success_rate": test_suite_results["success_rate"]
                }
            })
            
            if suite_success:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Run Test Suite",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 4: Validate all configurations
        try:
            all_validation_results = self.validator.validate_all_configurations()
            has_validation_results = len(all_validation_results) > 0
            
            results["tests"].append({
                "name": "Validate All Configurations",
                "passed": has_validation_results,
                "details": {
                    "config_count": len(all_validation_results),
                    "validated_configs": list(all_validation_results.keys())
                }
            })
            
            if has_validation_results:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Validate All Configurations",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 5: Validator status
        try:
            validator_status = self.validator.get_validator_status()
            status_operational = validator_status["status"] == "operational"
            
            results["tests"].append({
                "name": "Validator Status",
                "passed": status_operational,
                "details": validator_status
            })
            
            if status_operational:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Validator Status",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        logger.info(f"Configuration Validator Tests: {results['passed']}/{results['passed'] + results['failed']} passed")
        return results
    
    async def test_configuration_versioning(self) -> Dict[str, Any]:
        """Test the security configuration versioning system."""
        logger.info("Testing Security Configuration Versioning...")
        
        results = {
            "test_name": "Security Configuration Versioning",
            "tests": [],
            "passed": 0,
            "failed": 0
        }
        
        # Test 1: Create version
        try:
            test_config = {
                "version_test": "v1.0",
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            
            import uuid
            test_user_id = str(uuid.uuid4())
            
            version = self.versioning.create_version(
                "test_versioned_config",
                test_config,
                created_by=test_user_id,
                description="Test version creation"
            )
            
            version_created = version is not None and version.version_number == 1
            
            results["tests"].append({
                "name": "Create Version",
                "passed": version_created,
                "details": {
                    "version_id": version.version_id if version else None,
                    "version_number": version.version_number if version else None,
                    "checksum": version.checksum if version else None
                }
            })
            
            if version_created:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Create Version",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 2: Get versions
        try:
            versions = self.versioning.get_versions("test_versioned_config")
            has_versions = len(versions) > 0
            
            results["tests"].append({
                "name": "Get Versions",
                "passed": has_versions,
                "details": {
                    "version_count": len(versions),
                    "version_numbers": [v.version_number for v in versions]
                }
            })
            
            if has_versions:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Get Versions",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 3: Create second version and compare
        try:
            test_config_v2 = {
                "version_test": "v2.0",
                "new_feature": "added",
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            
            version2 = self.versioning.create_version(
                "test_versioned_config",
                test_config_v2,
                created_by=test_user_id,
                description="Test version 2"
            )
            
            # Compare versions
            comparison = self.versioning.compare_versions("test_versioned_config", 1, 2)
            has_differences = len(comparison["differences"]["modified"]) > 0 or len(comparison["differences"]["added"]) > 0
            
            results["tests"].append({
                "name": "Version Comparison",
                "passed": has_differences,
                "details": {
                    "version2_created": version2 is not None,
                    "has_differences": has_differences,
                    "differences": comparison["differences"] if has_differences else None
                }
            })
            
            if has_differences:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Version Comparison",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 4: Create rollback plan
        try:
            rollback_plan = self.versioning.create_rollback_plan(
                "test_versioned_config",
                1,  # Rollback to version 1
                created_by=test_user_id
            )
            
            plan_created = rollback_plan is not None and rollback_plan.target_version == 1
            
            results["tests"].append({
                "name": "Create Rollback Plan",
                "passed": plan_created,
                "details": {
                    "plan_id": rollback_plan.plan_id if rollback_plan else None,
                    "target_version": rollback_plan.target_version if rollback_plan else None,
                    "risk_level": rollback_plan.risk_level if rollback_plan else None,
                    "step_count": len(rollback_plan.rollback_steps) if rollback_plan else 0
                }
            })
            
            if plan_created:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Create Rollback Plan",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 5: Version statistics
        try:
            stats = self.versioning.get_version_statistics("test_versioned_config")
            has_stats = stats["total_versions"] > 0
            
            results["tests"].append({
                "name": "Version Statistics",
                "passed": has_stats,
                "details": stats
            })
            
            if has_stats:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Version Statistics",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        # Test 6: Versioning status
        try:
            versioning_status = self.versioning.get_versioning_status()
            status_operational = versioning_status["status"] == "operational"
            
            results["tests"].append({
                "name": "Versioning Status",
                "passed": status_operational,
                "details": versioning_status
            })
            
            if status_operational:
                results["passed"] += 1
            else:
                results["failed"] += 1
                
        except Exception as e:
            results["tests"].append({
                "name": "Versioning Status",
                "passed": False,
                "error": str(e)
            })
            results["failed"] += 1
        
        logger.info(f"Configuration Versioning Tests: {results['passed']}/{results['passed'] + results['failed']} passed")
        return results
    
    async def run_comprehensive_tests(self) -> Dict[str, Any]:
        """Run comprehensive tests for all components."""
        logger.info("Starting Comprehensive Security Configuration Management Tests...")
        
        start_time = datetime.now(timezone.utc)
        
        # Run all test suites
        config_results = await self.test_configuration_service()
        policy_results = await self.test_policy_engine()
        validator_results = await self.test_configuration_validator()
        versioning_results = await self.test_configuration_versioning()
        
        end_time = datetime.now(timezone.utc)
        
        # Compile overall results
        overall_results = {
            "test_suite": "Security Configuration Management",
            "start_time": start_time.isoformat(),
            "end_time": end_time.isoformat(),
            "duration_seconds": (end_time - start_time).total_seconds(),
            "component_results": {
                "configuration_service": config_results,
                "policy_engine": policy_results,
                "configuration_validator": validator_results,
                "configuration_versioning": versioning_results
            },
            "summary": {
                "total_tests": (
                    config_results["passed"] + config_results["failed"] +
                    policy_results["passed"] + policy_results["failed"] +
                    validator_results["passed"] + validator_results["failed"] +
                    versioning_results["passed"] + versioning_results["failed"]
                ),
                "total_passed": (
                    config_results["passed"] +
                    policy_results["passed"] +
                    validator_results["passed"] +
                    versioning_results["passed"]
                ),
                "total_failed": (
                    config_results["failed"] +
                    policy_results["failed"] +
                    validator_results["failed"] +
                    versioning_results["failed"]
                )
            }
        }
        
        overall_results["summary"]["success_rate"] = (
            overall_results["summary"]["total_passed"] / 
            overall_results["summary"]["total_tests"]
            if overall_results["summary"]["total_tests"] > 0 else 0
        )
        
        # Log summary
        logger.info(f"Comprehensive Tests Completed:")
        logger.info(f"  Total Tests: {overall_results['summary']['total_tests']}")
        logger.info(f"  Passed: {overall_results['summary']['total_passed']}")
        logger.info(f"  Failed: {overall_results['summary']['total_failed']}")
        logger.info(f"  Success Rate: {overall_results['summary']['success_rate']:.2%}")
        logger.info(f"  Duration: {overall_results['duration_seconds']:.2f} seconds")
        
        return overall_results


async def main():
    """Main function to run the comprehensive tests."""
    try:
        tester = SecurityConfigManagementTester()
        results = await tester.run_comprehensive_tests()
        
        # Print detailed results
        print("\n" + "="*80)
        print("SECURITY CONFIGURATION MANAGEMENT TEST RESULTS")
        print("="*80)
        
        print(f"\nOverall Summary:")
        print(f"  Test Suite: {results['test_suite']}")
        print(f"  Duration: {results['duration_seconds']:.2f} seconds")
        print(f"  Total Tests: {results['summary']['total_tests']}")
        print(f"  Passed: {results['summary']['total_passed']}")
        print(f"  Failed: {results['summary']['total_failed']}")
        print(f"  Success Rate: {results['summary']['success_rate']:.2%}")
        
        # Component details
        for component_name, component_results in results['component_results'].items():
            print(f"\n{component_name.replace('_', ' ').title()}:")
            print(f"  Passed: {component_results['passed']}")
            print(f"  Failed: {component_results['failed']}")
            
            # Show failed tests
            failed_tests = [t for t in component_results['tests'] if not t['passed']]
            if failed_tests:
                print(f"  Failed Tests:")
                for test in failed_tests:
                    print(f"    - {test['name']}: {test.get('error', 'Unknown error')}")
        
        print("\n" + "="*80)
        
        # Save results to file
        with open('email-service/security_config_test_results.json', 'w') as f:
            json.dump(results, f, indent=2, default=str)
        
        print(f"Detailed results saved to: security_config_test_results.json")
        
        return results['summary']['total_failed'] == 0
        
    except Exception as e:
        logger.error(f"Test execution failed: {e}")
        print(f"\nTest execution failed: {e}")
        return False


if __name__ == "__main__":
    success = asyncio.run(main())
    exit(0 if success else 1)