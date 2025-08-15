"""
Integrated Security Configuration and Policy Management System

This module provides a unified interface for all security configuration
and policy management components with hot-reload and audit capabilities.
"""

import asyncio
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Callable
from dataclasses import asdict

from .security_config import SecurityConfigManager, security_config_manager
from .policy_engine import PolicyEngine, policy_engine, ThreatContext, PolicyExecution
from .config_validator import SecurityConfigValidator, ValidationIssue, TestExecution
from .audit_manager import SecurityAuditManager, audit_manager, AuditEventType, AuditSeverity

logger = logging.getLogger(__name__)


class IntegratedSecurityManager:
    """
    Unified security configuration and policy management system
    """
    
    def __init__(self):
        self.config_manager = security_config_manager
        self.policy_engine = policy_engine
        self.audit_manager = audit_manager
        self.validator = SecurityConfigValidator(self.config_manager, self.policy_engine)
        
        self._initialized = False
        self._hot_reload_enabled = False
        
        # Register configuration change callbacks
        self.config_manager.register_change_callback(self._on_config_change)
    
    async def initialize(self, enable_hot_reload: bool = True) -> bool:
        """
        Initialize the integrated security management system
        
        Args:
            enable_hot_reload: Enable hot-reload monitoring
            
        Returns:
            True if initialization successful
        """
        try:
            # Log system startup
            await self.audit_manager.log_event(
                event_type=AuditEventType.SYSTEM_START,
                severity=AuditSeverity.INFO,
                resource_type="security_system",
                resource_id="integrated_manager",
                action="initialize",
                details={
                    "hot_reload_enabled": enable_hot_reload,
                    "components": ["config_manager", "policy_engine", "validator", "audit_manager"]
                }
            )
            
            # Load policy rules from files
            self.policy_engine.load_rules_from_files()
            
            # Start hot-reload monitoring if enabled
            if enable_hot_reload:
                self.config_manager.start_hot_reload()
                self._hot_reload_enabled = True
            
            # Run initial validation
            await self._run_initial_validation()
            
            self._initialized = True
            logger.info("Integrated Security Manager initialized successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to initialize Integrated Security Manager: {e}")
            await self.audit_manager.log_event(
                event_type=AuditEventType.SYSTEM_START,
                severity=AuditSeverity.ERROR,
                resource_type="security_system",
                resource_id="integrated_manager",
                action="initialize",
                details={"error": str(e)},
                success=False,
                error_message=str(e)
            )
            return False
    
    async def shutdown(self):
        """Shutdown the security management system"""
        try:
            # Stop hot-reload monitoring
            if self._hot_reload_enabled:
                self.config_manager.stop_hot_reload()
            
            # Log system shutdown
            await self.audit_manager.log_event(
                event_type=AuditEventType.SYSTEM_STOP,
                severity=AuditSeverity.INFO,
                resource_type="security_system",
                resource_id="integrated_manager",
                action="shutdown",
                details={"graceful_shutdown": True}
            )
            
            self._initialized = False
            logger.info("Integrated Security Manager shutdown completed")
            
        except Exception as e:
            logger.error(f"Error during shutdown: {e}")
    
    async def _run_initial_validation(self):
        """Run initial validation of all configurations"""
        try:
            # Validate all configurations
            all_configs = self.config_manager.export_config()
            total_issues = 0
            
            for config_name, config_data in all_configs.items():
                issues = await self.validator.validate_configuration(config_name, config_data)
                total_issues += len(issues)
                
                if issues:
                    await self.audit_manager.log_event(
                        event_type=AuditEventType.VALIDATION_RUN,
                        severity=AuditSeverity.WARNING,
                        resource_type="configuration",
                        resource_id=config_name,
                        action="initial_validation",
                        details={
                            "issues_found": len(issues),
                            "issues": [asdict(issue) for issue in issues]
                        }
                    )
            
            # Run security tests
            test_results = await self.validator.run_security_tests()
            failed_tests = [t for t in test_results if t.result.value == "fail"]
            
            if failed_tests:
                await self.audit_manager.log_event(
                    event_type=AuditEventType.TEST_EXECUTION,
                    severity=AuditSeverity.WARNING,
                    resource_type="security_system",
                    resource_id="integrated_manager",
                    action="initial_testing",
                    details={
                        "total_tests": len(test_results),
                        "failed_tests": len(failed_tests),
                        "failed_test_names": [t.test_name for t in failed_tests]
                    }
                )
            
            logger.info(f"Initial validation completed: {total_issues} configuration issues, {len(failed_tests)} failed tests")
            
        except Exception as e:
            logger.error(f"Error during initial validation: {e}")
    
    async def _on_config_change(self, config_name: str, config_data: Dict[str, Any], change_type):
        """Handle configuration changes"""
        try:
            # Log the configuration change
            await self.audit_manager.log_event(
                event_type=AuditEventType.CONFIG_UPDATE,
                severity=AuditSeverity.INFO,
                resource_type="configuration",
                resource_id=config_name,
                action=f"config_{change_type.value}",
                details={
                    "change_type": change_type.value,
                    "hot_reload": True
                },
                after_state=config_data
            )
            
            # Validate the new configuration
            issues = await self.validator.validate_configuration(config_name, config_data)
            if issues:
                critical_issues = [i for i in issues if i.severity.value == "critical"]
                if critical_issues:
                    await self.audit_manager.log_event(
                        event_type=AuditEventType.CONFIG_UPDATE,
                        severity=AuditSeverity.CRITICAL,
                        resource_type="configuration",
                        resource_id=config_name,
                        action="validation_failed",
                        details={
                            "critical_issues": len(critical_issues),
                            "issues": [asdict(issue) for issue in critical_issues]
                        }
                    )
            
            logger.info(f"Configuration change processed: {config_name}")
            
        except Exception as e:
            logger.error(f"Error handling configuration change for {config_name}: {e}")
    
    # Configuration Management Methods
    async def get_configuration(self, config_name: str) -> Optional[Dict[str, Any]]:
        """Get a security configuration"""
        return self.config_manager.get_config(config_name)
    
    async def update_configuration(self, config_name: str, config_data: Dict[str, Any],
                                 user_id: Optional[str] = None, description: Optional[str] = None,
                                 require_approval: bool = False) -> bool:
        """
        Update a security configuration with validation and audit
        
        Args:
            config_name: Name of the configuration
            config_data: New configuration data
            user_id: User making the change
            description: Description of the change
            require_approval: Whether to require approval workflow
            
        Returns:
            True if update successful
        """
        try:
            current_config = self.config_manager.get_config(config_name) or {}
            
            # If approval is required, create change request
            if require_approval:
                request_id = await self.audit_manager.create_change_request(
                    resource_type="configuration",
                    resource_id=config_name,
                    change_type="update",
                    current_state=current_config,
                    proposed_state=config_data,
                    justification=description or "Configuration update",
                    requested_by=user_id or "system"
                )
                
                logger.info(f"Change request created for {config_name}: {request_id}")
                return True
            
            # Validate configuration
            issues = await self.validator.validate_configuration(config_name, config_data)
            critical_issues = [i for i in issues if i.severity.value == "critical"]
            
            if critical_issues:
                await self.audit_manager.log_event(
                    event_type=AuditEventType.CONFIG_UPDATE,
                    severity=AuditSeverity.ERROR,
                    resource_type="configuration",
                    resource_id=config_name,
                    action="update_rejected",
                    details={
                        "reason": "critical_validation_issues",
                        "issues": [asdict(issue) for issue in critical_issues]
                    },
                    user_id=user_id,
                    success=False,
                    error_message="Critical validation issues found"
                )
                return False
            
            # Update configuration
            success = self.config_manager.set_config(
                config_name, config_data, user_id, description
            )
            
            if success:
                await self.audit_manager.log_event(
                    event_type=AuditEventType.CONFIG_UPDATE,
                    severity=AuditSeverity.INFO,
                    resource_type="configuration",
                    resource_id=config_name,
                    action="update_success",
                    details={
                        "description": description,
                        "validation_issues": len(issues)
                    },
                    user_id=user_id,
                    before_state=current_config,
                    after_state=config_data
                )
            
            return success
            
        except Exception as e:
            await self.audit_manager.log_event(
                event_type=AuditEventType.CONFIG_UPDATE,
                severity=AuditSeverity.ERROR,
                resource_type="configuration",
                resource_id=config_name,
                action="update_error",
                details={"error": str(e)},
                user_id=user_id,
                success=False,
                error_message=str(e)
            )
            logger.error(f"Error updating configuration {config_name}: {e}")
            return False
    
    async def rollback_configuration(self, config_name: str, target_version: str,
                                   user_id: Optional[str] = None) -> bool:
        """
        Rollback a configuration to a previous version
        
        Args:
            config_name: Name of the configuration
            target_version: Version to rollback to
            user_id: User performing the rollback
            
        Returns:
            True if rollback successful
        """
        try:
            success = self.config_manager.rollback_config(config_name, target_version, user_id)
            
            if success:
                await self.audit_manager.log_event(
                    event_type=AuditEventType.CONFIG_ROLLBACK,
                    severity=AuditSeverity.WARNING,
                    resource_type="configuration",
                    resource_id=config_name,
                    action="rollback_success",
                    details={
                        "target_version": target_version,
                        "rollback_reason": "manual_rollback"
                    },
                    user_id=user_id
                )
            
            return success
            
        except Exception as e:
            await self.audit_manager.log_event(
                event_type=AuditEventType.CONFIG_ROLLBACK,
                severity=AuditSeverity.ERROR,
                resource_type="configuration",
                resource_id=config_name,
                action="rollback_error",
                details={"error": str(e), "target_version": target_version},
                user_id=user_id,
                success=False,
                error_message=str(e)
            )
            logger.error(f"Error rolling back configuration {config_name}: {e}")
            return False
    
    # Policy Management Methods
    async def evaluate_threat(self, context: ThreatContext, user_id: Optional[str] = None) -> List[PolicyExecution]:
        """
        Evaluate a threat context against security policies
        
        Args:
            context: Threat analysis context
            user_id: User associated with the evaluation
            
        Returns:
            List of policy executions
        """
        try:
            executions = await self.policy_engine.evaluate_threat(context)
            
            # Log policy executions
            for execution in executions:
                await self.audit_manager.log_event(
                    event_type=AuditEventType.POLICY_EXECUTE,
                    severity=AuditSeverity.INFO if execution.success else AuditSeverity.ERROR,
                    resource_type="policy_rule",
                    resource_id=execution.rule_id,
                    action="policy_execution",
                    details={
                        "rule_name": execution.rule_name,
                        "actions_taken": [action.value for action in execution.actions_taken],
                        "threat_level": execution.threat_level.value,
                        "success": execution.success,
                        "context": execution.context
                    },
                    user_id=user_id,
                    success=execution.success,
                    error_message=execution.error_message
                )
            
            return executions
            
        except Exception as e:
            await self.audit_manager.log_event(
                event_type=AuditEventType.POLICY_EXECUTE,
                severity=AuditSeverity.ERROR,
                resource_type="policy_engine",
                resource_id="threat_evaluation",
                action="evaluation_error",
                details={"error": str(e), "context": asdict(context)},
                user_id=user_id,
                success=False,
                error_message=str(e)
            )
            logger.error(f"Error evaluating threat: {e}")
            return []
    
    # Validation and Testing Methods
    async def validate_all_configurations(self, user_id: Optional[str] = None) -> Dict[str, List[ValidationIssue]]:
        """
        Validate all security configurations
        
        Args:
            user_id: User requesting validation
            
        Returns:
            Dictionary of configuration names to validation issues
        """
        try:
            all_configs = self.config_manager.export_config()
            all_issues = {}
            
            for config_name, config_data in all_configs.items():
                issues = await self.validator.validate_configuration(config_name, config_data)
                all_issues[config_name] = issues
                
                if issues:
                    await self.audit_manager.log_event(
                        event_type=AuditEventType.VALIDATION_RUN,
                        severity=AuditSeverity.INFO,
                        resource_type="configuration",
                        resource_id=config_name,
                        action="validation_completed",
                        details={
                            "issues_found": len(issues),
                            "critical_issues": len([i for i in issues if i.severity.value == "critical"]),
                            "error_issues": len([i for i in issues if i.severity.value == "error"])
                        },
                        user_id=user_id
                    )
            
            return all_issues
            
        except Exception as e:
            await self.audit_manager.log_event(
                event_type=AuditEventType.VALIDATION_RUN,
                severity=AuditSeverity.ERROR,
                resource_type="security_system",
                resource_id="validation",
                action="validation_error",
                details={"error": str(e)},
                user_id=user_id,
                success=False,
                error_message=str(e)
            )
            logger.error(f"Error validating configurations: {e}")
            return {}
    
    async def run_security_tests(self, test_names: Optional[List[str]] = None,
                               user_id: Optional[str] = None) -> List[TestExecution]:
        """
        Run security configuration tests
        
        Args:
            test_names: Specific tests to run
            user_id: User requesting tests
            
        Returns:
            List of test execution results
        """
        try:
            executions = await self.validator.run_security_tests(test_names)
            
            # Log test execution
            failed_tests = [e for e in executions if e.result.value == "fail"]
            await self.audit_manager.log_event(
                event_type=AuditEventType.TEST_EXECUTION,
                severity=AuditSeverity.WARNING if failed_tests else AuditSeverity.INFO,
                resource_type="security_system",
                resource_id="testing",
                action="test_execution",
                details={
                    "total_tests": len(executions),
                    "passed_tests": len([e for e in executions if e.result.value == "pass"]),
                    "failed_tests": len(failed_tests),
                    "error_tests": len([e for e in executions if e.result.value == "error"]),
                    "test_names": test_names or "all"
                },
                user_id=user_id
            )
            
            return executions
            
        except Exception as e:
            await self.audit_manager.log_event(
                event_type=AuditEventType.TEST_EXECUTION,
                severity=AuditSeverity.ERROR,
                resource_type="security_system",
                resource_id="testing",
                action="test_error",
                details={"error": str(e), "test_names": test_names},
                user_id=user_id,
                success=False,
                error_message=str(e)
            )
            logger.error(f"Error running security tests: {e}")
            return []
    
    # Reporting Methods
    async def generate_security_report(self, start_date: datetime, end_date: datetime,
                                     user_id: Optional[str] = None) -> Dict[str, Any]:
        """
        Generate comprehensive security report
        
        Args:
            start_date: Report start date
            end_date: Report end date
            user_id: User requesting report
            
        Returns:
            Security report data
        """
        try:
            # Generate audit report
            audit_report = self.audit_manager.generate_audit_report(start_date, end_date)
            
            # Get configuration summary
            config_summary = self.config_manager.get_config_summary()
            
            # Get policy statistics
            policy_stats = self.policy_engine.get_rule_statistics()
            
            # Run current validation
            validation_issues = await self.validate_all_configurations(user_id)
            
            # Compile comprehensive report
            security_report = {
                "report_metadata": {
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "generated_by": user_id,
                    "period": {
                        "start_date": start_date.isoformat(),
                        "end_date": end_date.isoformat()
                    }
                },
                "audit_summary": audit_report,
                "configuration_summary": config_summary,
                "policy_statistics": policy_stats,
                "current_validation": {
                    "total_configurations": len(validation_issues),
                    "configurations_with_issues": len([c for c, issues in validation_issues.items() if issues]),
                    "total_issues": sum(len(issues) for issues in validation_issues.values()),
                    "critical_issues": sum(len([i for i in issues if i.severity.value == "critical"]) for issues in validation_issues.values())
                },
                "system_health": {
                    "hot_reload_enabled": self._hot_reload_enabled,
                    "hash_chain_integrity": self.audit_manager.verify_hash_chain(),
                    "total_policy_rules": len(self.policy_engine.list_rules()),
                    "active_policy_rules": len(self.policy_engine.list_rules(enabled_only=True))
                }
            }
            
            # Log report generation
            await self.audit_manager.log_event(
                event_type=AuditEventType.CONFIG_CREATE,
                severity=AuditSeverity.INFO,
                resource_type="security_system",
                resource_id="reporting",
                action="generate_report",
                details={
                    "report_type": "comprehensive_security_report",
                    "period_days": (end_date - start_date).days,
                    "total_events": audit_report["summary"]["total_events"]
                },
                user_id=user_id
            )
            
            return security_report
            
        except Exception as e:
            await self.audit_manager.log_event(
                event_type=AuditEventType.CONFIG_CREATE,
                severity=AuditSeverity.ERROR,
                resource_type="security_system",
                resource_id="reporting",
                action="report_error",
                details={"error": str(e)},
                user_id=user_id,
                success=False,
                error_message=str(e)
            )
            logger.error(f"Error generating security report: {e}")
            return {}
    
    # Health Check Methods
    def get_system_health(self) -> Dict[str, Any]:
        """Get system health status"""
        return {
            "initialized": self._initialized,
            "hot_reload_enabled": self._hot_reload_enabled,
            "components": {
                "config_manager": "operational",
                "policy_engine": "operational",
                "validator": "operational",
                "audit_manager": "operational"
            },
            "integrity": {
                "hash_chain_valid": self.audit_manager.verify_hash_chain(),
                "audit_signing_enabled": self.audit_manager._enable_signing
            },
            "statistics": {
                "total_configurations": len(self.config_manager._configs),
                "total_policy_rules": len(self.policy_engine._rules),
                "total_audit_events": len(self.audit_manager._events),
                "pending_change_requests": len([r for r in self.audit_manager._change_requests.values() if not r.approved and not r.rejected])
            }
        }


# Global instance
integrated_security_manager = IntegratedSecurityManager()