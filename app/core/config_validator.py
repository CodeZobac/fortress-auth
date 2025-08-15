"""
Security Configuration Validation and Testing Framework

This module provides comprehensive validation and testing capabilities
for security configurations and policies.
"""

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple, Callable
from dataclasses import dataclass, asdict
from enum import Enum
import jsonschema
from jsonschema import validate, ValidationError
import re
import ipaddress
from pathlib import Path

from .security_config import SecurityConfigManager, ConfigValidationError
from .policy_engine import PolicyEngine, PolicyRule, ThreatContext, PolicyExecution

logger = logging.getLogger(__name__)


class ValidationSeverity(Enum):
    """Validation issue severity levels"""
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class TestResult(Enum):
    """Test execution results"""
    PASS = "pass"
    FAIL = "fail"
    SKIP = "skip"
    ERROR = "error"


@dataclass
class ValidationIssue:
    """Configuration validation issue"""
    severity: ValidationSeverity
    category: str
    message: str
    field: Optional[str] = None
    suggestion: Optional[str] = None
    code: Optional[str] = None


@dataclass
class ConfigTest:
    """Configuration test definition"""
    name: str
    description: str
    test_function: Callable
    category: str
    severity: ValidationSeverity = ValidationSeverity.ERROR
    enabled: bool = True


@dataclass
class TestExecution:
    """Test execution result"""
    test_name: str
    result: TestResult
    execution_time: float
    message: Optional[str] = None
    details: Optional[Dict[str, Any]] = None
    timestamp: Optional[datetime] = None


class SecurityConfigValidator:
    """
    Comprehensive security configuration validator and tester
    """
    
    def __init__(self, config_manager: SecurityConfigManager, policy_engine: PolicyEngine):
        self.config_manager = config_manager
        self.policy_engine = policy_engine
        self._tests: Dict[str, ConfigTest] = {}
        self._validation_rules: Dict[str, List[Callable]] = {}
        
        # Initialize validation rules and tests
        self._initialize_validation_rules()
        self._initialize_security_tests()
    
    def _initialize_validation_rules(self):
        """Initialize configuration validation rules"""
        self._validation_rules = {
            "password_policy": [
                self._validate_password_strength_requirements,
                self._validate_password_age_policy,
                self._validate_password_history_settings
            ],
            "rate_limiting": [
                self._validate_rate_limit_thresholds,
                self._validate_lockout_settings,
                self._validate_ip_whitelist
            ],
            "session_security": [
                self._validate_token_lifetimes,
                self._validate_session_limits,
                self._validate_security_thresholds
            ],
            "threat_detection": [
                self._validate_threat_thresholds,
                self._validate_ml_settings,
                self._validate_intelligence_feeds
            ],
            "encryption": [
                self._validate_encryption_algorithms,
                self._validate_key_settings,
                self._validate_argon2_parameters
            ],
            "audit_logging": [
                self._validate_logging_settings,
                self._validate_retention_policy,
                self._validate_export_settings
            ]
        }
    
    def _initialize_security_tests(self):
        """Initialize security configuration tests"""
        tests = [
            ConfigTest(
                name="password_policy_strength",
                description="Test password policy strength requirements",
                test_function=self._test_password_policy_strength,
                category="password_security",
                severity=ValidationSeverity.CRITICAL
            ),
            ConfigTest(
                name="rate_limiting_effectiveness",
                description="Test rate limiting configuration effectiveness",
                test_function=self._test_rate_limiting_effectiveness,
                category="rate_limiting",
                severity=ValidationSeverity.ERROR
            ),
            ConfigTest(
                name="session_security_hardening",
                description="Test session security hardening measures",
                test_function=self._test_session_security_hardening,
                category="session_security",
                severity=ValidationSeverity.ERROR
            ),
            ConfigTest(
                name="threat_detection_coverage",
                description="Test threat detection rule coverage",
                test_function=self._test_threat_detection_coverage,
                category="threat_detection",
                severity=ValidationSeverity.WARNING
            ),
            ConfigTest(
                name="encryption_strength",
                description="Test encryption algorithm and key strength",
                test_function=self._test_encryption_strength,
                category="encryption",
                severity=ValidationSeverity.CRITICAL
            ),
            ConfigTest(
                name="audit_logging_completeness",
                description="Test audit logging completeness and retention",
                test_function=self._test_audit_logging_completeness,
                category="audit_logging",
                severity=ValidationSeverity.WARNING
            ),
            ConfigTest(
                name="policy_rule_conflicts",
                description="Test for conflicting policy rules",
                test_function=self._test_policy_rule_conflicts,
                category="policy_engine",
                severity=ValidationSeverity.ERROR
            ),
            ConfigTest(
                name="security_baseline_compliance",
                description="Test compliance with security baselines",
                test_function=self._test_security_baseline_compliance,
                category="compliance",
                severity=ValidationSeverity.ERROR
            )
        ]
        
        for test in tests:
            self._tests[test.name] = test
    
    async def validate_configuration(self, config_name: str, 
                                   config_data: Dict[str, Any]) -> List[ValidationIssue]:
        """
        Validate a security configuration
        
        Args:
            config_name: Name of the configuration
            config_data: Configuration data to validate
            
        Returns:
            List of validation issues
        """
        issues = []
        
        # Schema validation
        try:
            self.config_manager.validate_config(config_name, config_data)
        except ConfigValidationError as e:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.ERROR,
                category="schema_validation",
                message=str(e),
                code="SCHEMA_VALIDATION_FAILED"
            ))
        
        # Custom validation rules
        if config_name in self._validation_rules:
            for validation_rule in self._validation_rules[config_name]:
                try:
                    rule_issues = await validation_rule(config_data)
                    issues.extend(rule_issues)
                except Exception as e:
                    issues.append(ValidationIssue(
                        severity=ValidationSeverity.ERROR,
                        category="validation_error",
                        message=f"Validation rule failed: {str(e)}",
                        code="VALIDATION_RULE_ERROR"
                    ))
        
        return issues
    
    async def run_security_tests(self, test_names: Optional[List[str]] = None) -> List[TestExecution]:
        """
        Run security configuration tests
        
        Args:
            test_names: Specific tests to run (all if None)
            
        Returns:
            List of test execution results
        """
        executions = []
        
        tests_to_run = test_names or list(self._tests.keys())
        
        for test_name in tests_to_run:
            if test_name not in self._tests:
                executions.append(TestExecution(
                    test_name=test_name,
                    result=TestResult.ERROR,
                    execution_time=0.0,
                    message=f"Test '{test_name}' not found",
                    timestamp=datetime.now(timezone.utc)
                ))
                continue
            
            test = self._tests[test_name]
            if not test.enabled:
                executions.append(TestExecution(
                    test_name=test_name,
                    result=TestResult.SKIP,
                    execution_time=0.0,
                    message="Test disabled",
                    timestamp=datetime.now(timezone.utc)
                ))
                continue
            
            # Execute test
            start_time = datetime.now()
            try:
                result = await test.test_function()
                execution_time = (datetime.now() - start_time).total_seconds()
                
                executions.append(TestExecution(
                    test_name=test_name,
                    result=TestResult.PASS if result["success"] else TestResult.FAIL,
                    execution_time=execution_time,
                    message=result.get("message"),
                    details=result.get("details"),
                    timestamp=datetime.now(timezone.utc)
                ))
                
            except Exception as e:
                execution_time = (datetime.now() - start_time).total_seconds()
                executions.append(TestExecution(
                    test_name=test_name,
                    result=TestResult.ERROR,
                    execution_time=execution_time,
                    message=f"Test execution failed: {str(e)}",
                    timestamp=datetime.now(timezone.utc)
                ))
        
        return executions
    
    # Validation Rules
    async def _validate_password_strength_requirements(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate password strength requirements"""
        issues = []
        
        min_length = config.get("min_length", 0)
        if min_length < 12:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.ERROR,
                category="password_security",
                field="min_length",
                message=f"Password minimum length {min_length} is below recommended 12 characters",
                suggestion="Set min_length to at least 12",
                code="WEAK_PASSWORD_LENGTH"
            ))
        
        # Check character requirements
        requirements = ["require_uppercase", "require_lowercase", "require_numbers", "require_symbols"]
        enabled_requirements = sum(1 for req in requirements if config.get(req, False))
        
        if enabled_requirements < 3:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="password_security",
                message=f"Only {enabled_requirements} character requirements enabled, recommend at least 3",
                suggestion="Enable more character type requirements",
                code="INSUFFICIENT_CHAR_REQUIREMENTS"
            ))
        
        # Check strength threshold
        strength_threshold = config.get("strength_threshold", 0)
        if strength_threshold < 3:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="password_security",
                field="strength_threshold",
                message="Password strength threshold is low",
                suggestion="Set strength_threshold to at least 3",
                code="LOW_STRENGTH_THRESHOLD"
            ))
        
        return issues
    
    async def _validate_password_age_policy(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate password age policy"""
        issues = []
        
        max_age_days = config.get("max_age_days", 0)
        if max_age_days > 90:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="password_security",
                field="max_age_days",
                message=f"Password max age {max_age_days} days exceeds recommended 90 days",
                suggestion="Consider reducing max_age_days to 90 or less",
                code="LONG_PASSWORD_AGE"
            ))
        
        return issues
    
    async def _validate_password_history_settings(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate password history settings"""
        issues = []
        
        history_count = config.get("history_count", 0)
        if history_count < 5:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="password_security",
                field="history_count",
                message=f"Password history count {history_count} is low",
                suggestion="Set history_count to at least 5",
                code="LOW_PASSWORD_HISTORY"
            ))
        
        return issues
    
    async def _validate_rate_limit_thresholds(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate rate limiting thresholds"""
        issues = []
        
        login_attempts = config.get("login_attempts", 0)
        if login_attempts > 10:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="rate_limiting",
                field="login_attempts",
                message=f"Login attempts threshold {login_attempts} is high",
                suggestion="Consider reducing to 5-10 attempts",
                code="HIGH_LOGIN_ATTEMPTS"
            ))
        
        window_minutes = config.get("window_minutes", 0)
        if window_minutes > 30:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="rate_limiting",
                field="window_minutes",
                message=f"Rate limiting window {window_minutes} minutes is long",
                suggestion="Consider reducing to 15-30 minutes",
                code="LONG_RATE_WINDOW"
            ))
        
        return issues
    
    async def _validate_lockout_settings(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate account lockout settings"""
        issues = []
        
        lockout_minutes = config.get("lockout_minutes", 0)
        if lockout_minutes < 15:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="rate_limiting",
                field="lockout_minutes",
                message=f"Lockout duration {lockout_minutes} minutes is short",
                suggestion="Consider increasing to at least 15 minutes",
                code="SHORT_LOCKOUT_DURATION"
            ))
        
        return issues
    
    async def _validate_ip_whitelist(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate IP whitelist configuration"""
        issues = []
        
        ip_whitelist = config.get("ip_whitelist", [])
        for ip in ip_whitelist:
            try:
                ipaddress.ip_network(ip, strict=False)
            except ValueError:
                issues.append(ValidationIssue(
                    severity=ValidationSeverity.ERROR,
                    category="rate_limiting",
                    field="ip_whitelist",
                    message=f"Invalid IP address or network: {ip}",
                    suggestion="Use valid IP addresses or CIDR notation",
                    code="INVALID_IP_WHITELIST"
                ))
        
        return issues
    
    async def _validate_token_lifetimes(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate token lifetime settings"""
        issues = []
        
        access_token_minutes = config.get("access_token_minutes", 0)
        if access_token_minutes > 60:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="session_security",
                field="access_token_minutes",
                message=f"Access token lifetime {access_token_minutes} minutes is long",
                suggestion="Consider reducing to 15-30 minutes",
                code="LONG_ACCESS_TOKEN_LIFETIME"
            ))
        
        refresh_token_days = config.get("refresh_token_days", 0)
        if refresh_token_days > 30:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="session_security",
                field="refresh_token_days",
                message=f"Refresh token lifetime {refresh_token_days} days is long",
                suggestion="Consider reducing to 7-14 days",
                code="LONG_REFRESH_TOKEN_LIFETIME"
            ))
        
        return issues
    
    async def _validate_session_limits(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate session limit settings"""
        issues = []
        
        max_concurrent = config.get("max_concurrent", 0)
        if max_concurrent > 5:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="session_security",
                field="max_concurrent",
                message=f"Max concurrent sessions {max_concurrent} is high",
                suggestion="Consider limiting to 3-5 sessions",
                code="HIGH_CONCURRENT_SESSIONS"
            ))
        
        return issues
    
    async def _validate_security_thresholds(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate security threshold settings"""
        issues = []
        
        threshold = config.get("suspicious_activity_threshold", 0)
        if threshold < 50:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="session_security",
                field="suspicious_activity_threshold",
                message=f"Suspicious activity threshold {threshold} is low",
                suggestion="Consider setting to 60-80",
                code="LOW_SECURITY_THRESHOLD"
            ))
        
        return issues
    
    async def _validate_threat_thresholds(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate threat detection thresholds"""
        issues = []
        
        risk_threshold = config.get("risk_threshold", 0)
        if risk_threshold < 60:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="threat_detection",
                field="risk_threshold",
                message=f"Risk threshold {risk_threshold} is low",
                suggestion="Consider setting to 70-80",
                code="LOW_RISK_THRESHOLD"
            ))
        
        return issues
    
    async def _validate_ml_settings(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate ML settings"""
        issues = []
        
        if not config.get("enable_ml", False):
            issues.append(ValidationIssue(
                severity=ValidationSeverity.INFO,
                category="threat_detection",
                field="enable_ml",
                message="Machine learning threat detection is disabled",
                suggestion="Consider enabling ML for better threat detection",
                code="ML_DISABLED"
            ))
        
        return issues
    
    async def _validate_intelligence_feeds(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate threat intelligence feed settings"""
        issues = []
        
        feeds = config.get("intelligence_feeds", [])
        if not feeds:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="threat_detection",
                field="intelligence_feeds",
                message="No threat intelligence feeds configured",
                suggestion="Configure threat intelligence feeds for better protection",
                code="NO_INTELLIGENCE_FEEDS"
            ))
        
        return issues
    
    async def _validate_encryption_algorithms(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate encryption algorithm settings"""
        issues = []
        
        algorithm = config.get("algorithm", "")
        if algorithm not in ["AES-256-GCM", "AES-256-CBC"]:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.ERROR,
                category="encryption",
                field="algorithm",
                message=f"Weak or unsupported encryption algorithm: {algorithm}",
                suggestion="Use AES-256-GCM for authenticated encryption",
                code="WEAK_ENCRYPTION_ALGORITHM"
            ))
        
        jwt_algorithm = config.get("jwt_algorithm", "")
        if jwt_algorithm not in ["RS256", "ES256"]:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.ERROR,
                category="encryption",
                field="jwt_algorithm",
                message=f"Weak JWT algorithm: {jwt_algorithm}",
                suggestion="Use RS256 or ES256 for JWT signing",
                code="WEAK_JWT_ALGORITHM"
            ))
        
        return issues
    
    async def _validate_key_settings(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate cryptographic key settings"""
        issues = []
        
        key_size = config.get("jwt_key_size", 0)
        if key_size < 2048:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.ERROR,
                category="encryption",
                field="jwt_key_size",
                message=f"JWT key size {key_size} is too small",
                suggestion="Use at least 2048-bit keys",
                code="SMALL_KEY_SIZE"
            ))
        
        rotation_days = config.get("key_rotation_days", 0)
        if rotation_days > 90:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="encryption",
                field="key_rotation_days",
                message=f"Key rotation period {rotation_days} days is long",
                suggestion="Consider rotating keys every 30-90 days",
                code="LONG_KEY_ROTATION"
            ))
        
        return issues
    
    async def _validate_argon2_parameters(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate Argon2 parameter settings"""
        issues = []
        
        memory = config.get("argon2_memory", 0)
        if memory < 32768:  # 32MB
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="encryption",
                field="argon2_memory",
                message=f"Argon2 memory {memory} KB is low",
                suggestion="Use at least 64MB (65536 KB) for better security",
                code="LOW_ARGON2_MEMORY"
            ))
        
        time_cost = config.get("argon2_time", 0)
        if time_cost < 2:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="encryption",
                field="argon2_time",
                message=f"Argon2 time cost {time_cost} is low",
                suggestion="Use at least 3 iterations",
                code="LOW_ARGON2_TIME"
            ))
        
        return issues
    
    async def _validate_logging_settings(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate audit logging settings"""
        issues = []
        
        if not config.get("enabled", False):
            issues.append(ValidationIssue(
                severity=ValidationSeverity.CRITICAL,
                category="audit_logging",
                field="enabled",
                message="Audit logging is disabled",
                suggestion="Enable audit logging for security compliance",
                code="AUDIT_LOGGING_DISABLED"
            ))
        
        if not config.get("tamper_proof", False):
            issues.append(ValidationIssue(
                severity=ValidationSeverity.ERROR,
                category="audit_logging",
                field="tamper_proof",
                message="Tamper-proof logging is disabled",
                suggestion="Enable tamper-proof logging for integrity",
                code="TAMPER_PROOF_DISABLED"
            ))
        
        return issues
    
    async def _validate_retention_policy(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate log retention policy"""
        issues = []
        
        retention_days = config.get("retention_days", 0)
        if retention_days < 90:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                category="audit_logging",
                field="retention_days",
                message=f"Log retention {retention_days} days is short",
                suggestion="Consider retaining logs for at least 90 days",
                code="SHORT_LOG_RETENTION"
            ))
        
        return issues
    
    async def _validate_export_settings(self, config: Dict[str, Any]) -> List[ValidationIssue]:
        """Validate log export settings"""
        issues = []
        
        export_formats = config.get("export_formats", [])
        if not export_formats:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.INFO,
                category="audit_logging",
                field="export_formats",
                message="No log export formats configured",
                suggestion="Configure export formats for compliance reporting",
                code="NO_EXPORT_FORMATS"
            ))
        
        return issues
    
    # Security Tests
    async def _test_password_policy_strength(self) -> Dict[str, Any]:
        """Test password policy strength"""
        config = self.config_manager.get_config("password_policy")
        if not config:
            return {"success": False, "message": "Password policy not found"}
        
        issues = await self._validate_password_strength_requirements(config)
        critical_issues = [i for i in issues if i.severity == ValidationSeverity.CRITICAL]
        error_issues = [i for i in issues if i.severity == ValidationSeverity.ERROR]
        
        success = len(critical_issues) == 0 and len(error_issues) == 0
        
        return {
            "success": success,
            "message": f"Found {len(critical_issues)} critical and {len(error_issues)} error issues",
            "details": {"issues": [asdict(i) for i in issues]}
        }
    
    async def _test_rate_limiting_effectiveness(self) -> Dict[str, Any]:
        """Test rate limiting effectiveness"""
        config = self.config_manager.get_config("rate_limiting")
        if not config:
            return {"success": False, "message": "Rate limiting config not found"}
        
        # Test various scenarios
        login_attempts = config.get("login_attempts", 0)
        window_minutes = config.get("window_minutes", 0)
        
        # Check if configuration provides adequate protection
        protection_score = 0
        if login_attempts <= 5:
            protection_score += 25
        if window_minutes <= 15:
            protection_score += 25
        if config.get("progressive_delay", False):
            protection_score += 25
        if config.get("adaptive_threshold", False):
            protection_score += 25
        
        success = protection_score >= 75
        
        return {
            "success": success,
            "message": f"Rate limiting protection score: {protection_score}/100",
            "details": {"protection_score": protection_score, "config": config}
        }
    
    async def _test_session_security_hardening(self) -> Dict[str, Any]:
        """Test session security hardening"""
        config = self.config_manager.get_config("session_security")
        if not config:
            return {"success": False, "message": "Session security config not found"}
        
        hardening_score = 0
        checks = [
            ("device_binding", "Device binding enabled"),
            ("ip_validation", "IP validation enabled"),
            ("geolocation_check", "Geolocation checking enabled"),
            ("rotation_enabled", "Token rotation enabled")
        ]
        
        for check, description in checks:
            if config.get(check, False):
                hardening_score += 25
        
        success = hardening_score >= 75
        
        return {
            "success": success,
            "message": f"Session hardening score: {hardening_score}/100",
            "details": {"hardening_score": hardening_score, "checks": checks}
        }
    
    async def _test_threat_detection_coverage(self) -> Dict[str, Any]:
        """Test threat detection rule coverage"""
        rules = self.policy_engine.list_rules(enabled_only=True)
        
        # Check coverage of key threat types
        threat_types = [
            "brute_force",
            "credential_stuffing",
            "suspicious_location",
            "device_anomaly",
            "session_hijacking"
        ]
        
        covered_threats = []
        for rule in rules:
            rule_name_lower = rule.name.lower()
            for threat_type in threat_types:
                if threat_type.replace("_", " ") in rule_name_lower:
                    covered_threats.append(threat_type)
        
        coverage_percentage = (len(set(covered_threats)) / len(threat_types)) * 100
        success = coverage_percentage >= 80
        
        return {
            "success": success,
            "message": f"Threat detection coverage: {coverage_percentage:.1f}%",
            "details": {
                "covered_threats": list(set(covered_threats)),
                "total_threats": threat_types,
                "coverage_percentage": coverage_percentage
            }
        }
    
    async def _test_encryption_strength(self) -> Dict[str, Any]:
        """Test encryption strength"""
        config = self.config_manager.get_config("encryption")
        if not config:
            return {"success": False, "message": "Encryption config not found"}
        
        strength_score = 0
        
        # Check algorithm strength
        if config.get("algorithm") == "AES-256-GCM":
            strength_score += 30
        elif config.get("algorithm") == "AES-256-CBC":
            strength_score += 20
        
        # Check JWT algorithm
        if config.get("jwt_algorithm") == "RS256":
            strength_score += 25
        elif config.get("jwt_algorithm") == "ES256":
            strength_score += 30
        
        # Check key size
        if config.get("jwt_key_size", 0) >= 2048:
            strength_score += 20
        
        # Check Argon2 parameters
        if config.get("argon2_memory", 0) >= 65536:  # 64MB
            strength_score += 15
        
        if config.get("argon2_time", 0) >= 3:
            strength_score += 10
        
        success = strength_score >= 80
        
        return {
            "success": success,
            "message": f"Encryption strength score: {strength_score}/100",
            "details": {"strength_score": strength_score, "config": config}
        }
    
    async def _test_audit_logging_completeness(self) -> Dict[str, Any]:
        """Test audit logging completeness"""
        config = self.config_manager.get_config("audit_logging")
        if not config:
            return {"success": False, "message": "Audit logging config not found"}
        
        completeness_score = 0
        
        if config.get("enabled", False):
            completeness_score += 30
        if config.get("tamper_proof", False):
            completeness_score += 25
        if config.get("real_time_alerts", False):
            completeness_score += 20
        if config.get("sensitive_data_masking", False):
            completeness_score += 15
        if config.get("retention_days", 0) >= 90:
            completeness_score += 10
        
        success = completeness_score >= 80
        
        return {
            "success": success,
            "message": f"Audit logging completeness: {completeness_score}/100",
            "details": {"completeness_score": completeness_score}
        }
    
    async def _test_policy_rule_conflicts(self) -> Dict[str, Any]:
        """Test for conflicting policy rules"""
        rules = self.policy_engine.list_rules()
        conflicts = []
        
        # Check for rules with same priority
        priority_groups = {}
        for rule in rules:
            if rule.priority not in priority_groups:
                priority_groups[rule.priority] = []
            priority_groups[rule.priority].append(rule)
        
        for priority, rule_group in priority_groups.items():
            if len(rule_group) > 1:
                conflicts.append({
                    "type": "priority_conflict",
                    "priority": priority,
                    "rules": [r.name for r in rule_group]
                })
        
        # Check for contradictory actions
        # This is a simplified check - in practice, you'd need more sophisticated logic
        
        success = len(conflicts) == 0
        
        return {
            "success": success,
            "message": f"Found {len(conflicts)} policy conflicts",
            "details": {"conflicts": conflicts}
        }
    
    async def _test_security_baseline_compliance(self) -> Dict[str, Any]:
        """Test compliance with security baselines"""
        compliance_checks = []
        
        # Check each configuration against baseline requirements
        configs_to_check = [
            "password_policy",
            "rate_limiting", 
            "session_security",
            "threat_detection",
            "encryption",
            "audit_logging"
        ]
        
        total_checks = 0
        passed_checks = 0
        
        for config_name in configs_to_check:
            config = self.config_manager.get_config(config_name)
            if config:
                issues = await self.validate_configuration(config_name, config)
                critical_issues = [i for i in issues if i.severity == ValidationSeverity.CRITICAL]
                error_issues = [i for i in issues if i.severity == ValidationSeverity.ERROR]
                
                total_checks += 1
                if len(critical_issues) == 0 and len(error_issues) == 0:
                    passed_checks += 1
                
                compliance_checks.append({
                    "config": config_name,
                    "passed": len(critical_issues) == 0 and len(error_issues) == 0,
                    "critical_issues": len(critical_issues),
                    "error_issues": len(error_issues)
                })
        
        compliance_percentage = (passed_checks / total_checks * 100) if total_checks > 0 else 0
        success = compliance_percentage >= 90
        
        return {
            "success": success,
            "message": f"Security baseline compliance: {compliance_percentage:.1f}%",
            "details": {
                "compliance_percentage": compliance_percentage,
                "passed_checks": passed_checks,
                "total_checks": total_checks,
                "checks": compliance_checks
            }
        }
    
    def generate_validation_report(self, issues: List[ValidationIssue]) -> Dict[str, Any]:
        """Generate a comprehensive validation report"""
        report = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "total_issues": len(issues),
            "issues_by_severity": {},
            "issues_by_category": {},
            "critical_issues": [],
            "recommendations": []
        }
        
        # Group by severity
        for severity in ValidationSeverity:
            severity_issues = [i for i in issues if i.severity == severity]
            report["issues_by_severity"][severity.value] = len(severity_issues)
        
        # Group by category
        categories = set(issue.category for issue in issues)
        for category in categories:
            category_issues = [i for i in issues if i.category == category]
            report["issues_by_category"][category] = len(category_issues)
        
        # Extract critical issues
        report["critical_issues"] = [
            asdict(issue) for issue in issues 
            if issue.severity == ValidationSeverity.CRITICAL
        ]
        
        # Generate recommendations
        if report["issues_by_severity"].get("critical", 0) > 0:
            report["recommendations"].append("Address critical security issues immediately")
        
        if report["issues_by_severity"].get("error", 0) > 0:
            report["recommendations"].append("Fix error-level configuration issues")
        
        if report["total_issues"] == 0:
            report["recommendations"].append("Configuration validation passed successfully")
        
        return report
    
    def generate_test_report(self, executions: List[TestExecution]) -> Dict[str, Any]:
        """Generate a comprehensive test report"""
        report = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "total_tests": len(executions),
            "results_summary": {},
            "failed_tests": [],
            "test_details": [],
            "overall_success_rate": 0.0,
            "recommendations": []
        }
        
        # Group by result
        for result in TestResult:
            result_tests = [e for e in executions if e.result == result]
            report["results_summary"][result.value] = len(result_tests)
        
        # Calculate success rate
        passed_tests = report["results_summary"].get("pass", 0)
        if len(executions) > 0:
            report["overall_success_rate"] = (passed_tests / len(executions)) * 100
        
        # Extract failed tests
        report["failed_tests"] = [
            asdict(execution) for execution in executions 
            if execution.result == TestResult.FAIL
        ]
        
        # Add all test details
        report["test_details"] = [asdict(execution) for execution in executions]
        
        # Generate recommendations
        if report["results_summary"].get("fail", 0) > 0:
            report["recommendations"].append("Address failed security tests")
        
        if report["results_summary"].get("error", 0) > 0:
            report["recommendations"].append("Fix test execution errors")
        
        if report["overall_success_rate"] == 100.0:
            report["recommendations"].append("All security tests passed successfully")
        
        return report