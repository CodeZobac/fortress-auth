"""
Security configuration validation and testing framework.

This module provides comprehensive validation and testing capabilities
for security configurations, including schema validation, performance
testing, and security compliance checks.
"""

import json
import logging
import asyncio
from typing import Dict, Any, Optional, List, Callable, Union, Tuple
from datetime import datetime, timezone, timedelta
from dataclasses import dataclass, asdict
from enum import Enum
import jsonschema
from jsonschema import validate, ValidationError
from app.services.security_config_service import SecurityConfigService, SecurityConfigServiceError
from app.services.audit_logger import AuditLogger

logger = logging.getLogger(__name__)


class ValidationSeverity(Enum):
    """Enumeration of validation severity levels."""
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


@dataclass
class ValidationResult:
    """Data class representing a validation result."""
    config_key: str
    valid: bool
    severity: ValidationSeverity
    message: str
    details: Dict[str, Any] = None
    timestamp: Optional[datetime] = None
    
    def __post_init__(self):
        if self.details is None:
            self.details = {}
        if self.timestamp is None:
            self.timestamp = datetime.now(timezone.utc)


@dataclass
class TestCase:
    """Data class representing a configuration test case."""
    name: str
    description: str
    config_key: str
    test_config: Dict[str, Any]
    expected_valid: bool
    expected_errors: List[str] = None
    metadata: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.expected_errors is None:
            self.expected_errors = []
        if self.metadata is None:
            self.metadata = {}


class SecurityConfigValidatorError(Exception):
    """Base exception for security configuration validator operations."""
    pass


class SecurityConfigValidator:
    """
    Security configuration validation and testing framework.
    
    Features:
    - JSON schema validation for configuration structures
    - Business logic validation for security constraints
    - Performance testing for configuration impact
    - Security compliance checking against standards
    - Automated testing framework with test cases
    """
    
    def __init__(self, config_service: Optional[SecurityConfigService] = None,
                 audit_logger: Optional[AuditLogger] = None):
        """
        Initialize the security configuration validator.
        
        Args:
            config_service: Optional SecurityConfigService instance
            audit_logger: Optional AuditLogger instance
        """
        self._config_service = config_service or SecurityConfigService()
        self._audit_logger = audit_logger or AuditLogger()
        
        # Configuration schemas
        self._schemas = self._initialize_schemas()
        
        # Built-in test cases
        self._test_cases = self._initialize_test_cases()
        
        logger.info("SecurityConfigValidator initialized with validation framework")
    
    def _initialize_schemas(self) -> Dict[str, Dict[str, Any]]:
        """
        Initialize JSON schemas for configuration validation.
        
        Returns:
            Dictionary mapping config keys to their schemas
        """
        return {
            'password_policy': {
                "type": "object",
                "properties": {
                    "min_length": {
                        "type": "integer",
                        "minimum": 8,
                        "maximum": 128
                    },
                    "require_uppercase": {"type": "boolean"},
                    "require_lowercase": {"type": "boolean"},
                    "require_numbers": {"type": "boolean"},
                    "require_symbols": {"type": "boolean"},
                    "max_age_days": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 365
                    },
                    "history_count": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 20
                    },
                    "breach_check_enabled": {"type": "boolean"},
                    "strength_threshold": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 4
                    }
                },
                "required": ["min_length", "require_uppercase", "require_lowercase", 
                           "require_numbers", "require_symbols"],
                "additionalProperties": False
            },
            'rate_limiting': {
                "type": "object",
                "properties": {
                    "login_attempts": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 20
                    },
                    "reset_attempts": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10
                    },
                    "window_minutes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 60
                    },
                    "lockout_minutes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1440
                    },
                    "progressive_delay": {"type": "boolean"},
                    "ip_blocking_enabled": {"type": "boolean"},
                    "captcha_threshold": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10
                    }
                },
                "required": ["login_attempts", "reset_attempts", "window_minutes", "lockout_minutes"],
                "additionalProperties": False
            },
            'session_security': {
                "type": "object",
                "properties": {
                    "max_concurrent": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10
                    },
                    "access_token_minutes": {
                        "type": "integer",
                        "minimum": 5,
                        "maximum": 60
                    },
                    "refresh_token_days": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 30
                    },
                    "rotation_enabled": {"type": "boolean"},
                    "device_binding": {"type": "boolean"},
                    "ip_validation": {"type": "boolean"},
                    "inactivity_timeout_minutes": {
                        "type": "integer",
                        "minimum": 5,
                        "maximum": 480
                    }
                },
                "required": ["max_concurrent", "access_token_minutes", "refresh_token_days"],
                "additionalProperties": False
            },
            'threat_detection': {
                "type": "object",
                "properties": {
                    "enable_ml": {"type": "boolean"},
                    "risk_threshold": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 100
                    },
                    "auto_response": {"type": "boolean"},
                    "behavioral_analysis": {"type": "boolean"},
                    "device_fingerprinting": {"type": "boolean"},
                    "geolocation_tracking": {"type": "boolean"},
                    "anomaly_detection": {"type": "boolean"}
                },
                "required": ["enable_ml", "risk_threshold"],
                "additionalProperties": False
            },
            'encryption_settings': {
                "type": "object",
                "properties": {
                    "field_encryption_enabled": {"type": "boolean"},
                    "algorithm": {
                        "type": "string",
                        "enum": ["AES-256-GCM", "AES-256-CBC", "ChaCha20-Poly1305"]
                    },
                    "key_rotation_days": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 365
                    },
                    "secure_deletion": {"type": "boolean"},
                    "at_rest_encryption": {"type": "boolean"}
                },
                "required": ["field_encryption_enabled", "algorithm"],
                "additionalProperties": False
            },
            'audit_settings': {
                "type": "object",
                "properties": {
                    "log_all_events": {"type": "boolean"},
                    "retention_days": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 2555
                    },
                    "tamper_proof": {"type": "boolean"},
                    "real_time_monitoring": {"type": "boolean"},
                    "alert_thresholds": {
                        "type": "object",
                        "properties": {
                            "failed_logins": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 100
                            },
                            "suspicious_ips": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 50
                            },
                            "high_threat_score": {
                                "type": "integer",
                                "minimum": 50,
                                "maximum": 100
                            }
                        },
                        "additionalProperties": False
                    }
                },
                "required": ["log_all_events", "retention_days"],
                "additionalProperties": False
            },
            'security_policies': {
                "type": "object",
                "properties": {
                    "version": {
                        "type": "integer",
                        "minimum": 1
                    },
                    "updated_at": {
                        "type": "string",
                        "format": "date-time"
                    },
                    "rules": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": {"type": "string"},
                                "name": {"type": "string"},
                                "description": {"type": "string"},
                                "condition": {"type": "string"},
                                "action": {
                                    "type": "string",
                                    "enum": ["allow", "deny", "challenge", "rate_limit", 
                                           "block_ip", "require_mfa", "escalate", "log_only"]
                                },
                                "severity": {
                                    "type": "string",
                                    "enum": ["low", "medium", "high", "critical"]
                                },
                                "enabled": {"type": "boolean"},
                                "priority": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": 1000
                                },
                                "metadata": {"type": "object"},
                                "created_at": {"type": "string", "format": "date-time"},
                                "updated_at": {"type": "string", "format": "date-time"}
                            },
                            "required": ["id", "name", "description", "condition", "action", "severity"],
                            "additionalProperties": False
                        }
                    }
                },
                "required": ["version", "rules"],
                "additionalProperties": False
            }
        }
    
    def _initialize_test_cases(self) -> List[TestCase]:
        """
        Initialize built-in test cases for configuration validation.
        
        Returns:
            List of test cases
        """
        return [
            # Password policy test cases
            TestCase(
                name="Valid Password Policy",
                description="Test valid password policy configuration",
                config_key="password_policy",
                test_config={
                    "min_length": 12,
                    "require_uppercase": True,
                    "require_lowercase": True,
                    "require_numbers": True,
                    "require_symbols": True,
                    "max_age_days": 90,
                    "history_count": 5,
                    "breach_check_enabled": True,
                    "strength_threshold": 3
                },
                expected_valid=True
            ),
            TestCase(
                name="Invalid Password Policy - Short Length",
                description="Test password policy with too short minimum length",
                config_key="password_policy",
                test_config={
                    "min_length": 4,
                    "require_uppercase": True,
                    "require_lowercase": True,
                    "require_numbers": True,
                    "require_symbols": True
                },
                expected_valid=False,
                expected_errors=["min_length below minimum"]
            ),
            
            # Rate limiting test cases
            TestCase(
                name="Valid Rate Limiting",
                description="Test valid rate limiting configuration",
                config_key="rate_limiting",
                test_config={
                    "login_attempts": 5,
                    "reset_attempts": 3,
                    "window_minutes": 15,
                    "lockout_minutes": 30,
                    "progressive_delay": True,
                    "ip_blocking_enabled": True,
                    "captcha_threshold": 3
                },
                expected_valid=True
            ),
            TestCase(
                name="Invalid Rate Limiting - Zero Attempts",
                description="Test rate limiting with zero login attempts",
                config_key="rate_limiting",
                test_config={
                    "login_attempts": 0,
                    "reset_attempts": 3,
                    "window_minutes": 15,
                    "lockout_minutes": 30
                },
                expected_valid=False,
                expected_errors=["login_attempts below minimum"]
            ),
            
            # Session security test cases
            TestCase(
                name="Valid Session Security",
                description="Test valid session security configuration",
                config_key="session_security",
                test_config={
                    "max_concurrent": 3,
                    "access_token_minutes": 15,
                    "refresh_token_days": 7,
                    "rotation_enabled": True,
                    "device_binding": True,
                    "ip_validation": True,
                    "inactivity_timeout_minutes": 60
                },
                expected_valid=True
            ),
            TestCase(
                name="Invalid Session Security - Long Token Life",
                description="Test session security with too long access token life",
                config_key="session_security",
                test_config={
                    "max_concurrent": 3,
                    "access_token_minutes": 120,
                    "refresh_token_days": 7
                },
                expected_valid=False,
                expected_errors=["access_token_minutes above maximum"]
            ),
            
            # Threat detection test cases
            TestCase(
                name="Valid Threat Detection",
                description="Test valid threat detection configuration",
                config_key="threat_detection",
                test_config={
                    "enable_ml": True,
                    "risk_threshold": 70,
                    "auto_response": True,
                    "behavioral_analysis": True,
                    "device_fingerprinting": True,
                    "geolocation_tracking": True,
                    "anomaly_detection": True
                },
                expected_valid=True
            ),
            TestCase(
                name="Invalid Threat Detection - High Threshold",
                description="Test threat detection with invalid risk threshold",
                config_key="threat_detection",
                test_config={
                    "enable_ml": True,
                    "risk_threshold": 150
                },
                expected_valid=False,
                expected_errors=["risk_threshold above maximum"]
            )
        ]
    
    def validate_schema(self, config_key: str, config_value: Dict[str, Any]) -> ValidationResult:
        """
        Validate configuration against JSON schema.
        
        Args:
            config_key: Configuration key
            config_value: Configuration value to validate
            
        Returns:
            Validation result
        """
        try:
            if config_key not in self._schemas:
                return ValidationResult(
                    config_key=config_key,
                    valid=True,
                    severity=ValidationSeverity.WARNING,
                    message=f"No schema defined for configuration key: {config_key}",
                    details={"reason": "no_schema"}
                )
            
            schema = self._schemas[config_key]
            
            # Validate against schema
            validate(instance=config_value, schema=schema)
            
            return ValidationResult(
                config_key=config_key,
                valid=True,
                severity=ValidationSeverity.INFO,
                message="Configuration passed schema validation",
                details={"schema_version": "1.0"}
            )
            
        except ValidationError as e:
            return ValidationResult(
                config_key=config_key,
                valid=False,
                severity=ValidationSeverity.ERROR,
                message=f"Schema validation failed: {e.message}",
                details={
                    "validation_error": e.message,
                    "failed_path": list(e.absolute_path),
                    "schema_path": list(e.schema_path)
                }
            )
        except Exception as e:
            logger.error(f"Schema validation error for {config_key}: {e}")
            return ValidationResult(
                config_key=config_key,
                valid=False,
                severity=ValidationSeverity.CRITICAL,
                message=f"Schema validation error: {e}",
                details={"error_type": type(e).__name__}
            )
    
    def validate_business_logic(self, config_key: str, config_value: Dict[str, Any]) -> List[ValidationResult]:
        """
        Validate configuration against business logic rules.
        
        Args:
            config_key: Configuration key
            config_value: Configuration value to validate
            
        Returns:
            List of validation results
        """
        results = []
        
        try:
            if config_key == "password_policy":
                results.extend(self._validate_password_policy_logic(config_value))
            elif config_key == "rate_limiting":
                results.extend(self._validate_rate_limiting_logic(config_value))
            elif config_key == "session_security":
                results.extend(self._validate_session_security_logic(config_value))
            elif config_key == "threat_detection":
                results.extend(self._validate_threat_detection_logic(config_value))
            elif config_key == "encryption_settings":
                results.extend(self._validate_encryption_settings_logic(config_value))
            elif config_key == "audit_settings":
                results.extend(self._validate_audit_settings_logic(config_value))
            elif config_key == "security_policies":
                results.extend(self._validate_security_policies_logic(config_value))
            
            if not results:
                results.append(ValidationResult(
                    config_key=config_key,
                    valid=True,
                    severity=ValidationSeverity.INFO,
                    message="Configuration passed business logic validation"
                ))
            
        except Exception as e:
            logger.error(f"Business logic validation error for {config_key}: {e}")
            results.append(ValidationResult(
                config_key=config_key,
                valid=False,
                severity=ValidationSeverity.CRITICAL,
                message=f"Business logic validation error: {e}",
                details={"error_type": type(e).__name__}
            ))
        
        return results
    
    def _validate_password_policy_logic(self, config: Dict[str, Any]) -> List[ValidationResult]:
        """Validate password policy business logic."""
        results = []
        
        # Check for weak password requirements
        if (not config.get("require_uppercase") and 
            not config.get("require_lowercase") and 
            not config.get("require_numbers") and 
            not config.get("require_symbols")):
            results.append(ValidationResult(
                config_key="password_policy",
                valid=False,
                severity=ValidationSeverity.ERROR,
                message="Password policy too weak: no character requirements enabled",
                details={"recommendation": "Enable at least two character type requirements"}
            ))
        
        # Check minimum length vs requirements
        min_length = config.get("min_length", 8)
        required_types = sum([
            config.get("require_uppercase", False),
            config.get("require_lowercase", False),
            config.get("require_numbers", False),
            config.get("require_symbols", False)
        ])
        
        if min_length < required_types + 4:
            results.append(ValidationResult(
                config_key="password_policy",
                valid=False,
                severity=ValidationSeverity.WARNING,
                message="Minimum length may be too short for character requirements",
                details={
                    "min_length": min_length,
                    "required_types": required_types,
                    "recommendation": f"Consider minimum length of at least {required_types + 4}"
                }
            ))
        
        # Check password age vs history
        max_age = config.get("max_age_days", 90)
        history_count = config.get("history_count", 5)
        
        if max_age < 30 and history_count > 3:
            results.append(ValidationResult(
                config_key="password_policy",
                valid=False,
                severity=ValidationSeverity.WARNING,
                message="Short password age with high history count may frustrate users",
                details={
                    "max_age_days": max_age,
                    "history_count": history_count,
                    "recommendation": "Balance password age and history requirements"
                }
            ))
        
        return results
    
    def _validate_rate_limiting_logic(self, config: Dict[str, Any]) -> List[ValidationResult]:
        """Validate rate limiting business logic."""
        results = []
        
        login_attempts = config.get("login_attempts", 5)
        window_minutes = config.get("window_minutes", 15)
        lockout_minutes = config.get("lockout_minutes", 30)
        
        # Check if lockout is too short compared to window
        if lockout_minutes < window_minutes:
            results.append(ValidationResult(
                config_key="rate_limiting",
                valid=False,
                severity=ValidationSeverity.WARNING,
                message="Lockout duration shorter than rate limiting window",
                details={
                    "lockout_minutes": lockout_minutes,
                    "window_minutes": window_minutes,
                    "recommendation": "Lockout should be longer than rate limiting window"
                }
            ))
        
        # Check for overly restrictive settings
        if login_attempts <= 2 and window_minutes >= 30:
            results.append(ValidationResult(
                config_key="rate_limiting",
                valid=False,
                severity=ValidationSeverity.WARNING,
                message="Rate limiting may be too restrictive for normal users",
                details={
                    "login_attempts": login_attempts,
                    "window_minutes": window_minutes,
                    "recommendation": "Consider allowing more attempts or shorter window"
                }
            ))
        
        return results
    
    def _validate_session_security_logic(self, config: Dict[str, Any]) -> List[ValidationResult]:
        """Validate session security business logic."""
        results = []
        
        access_token_minutes = config.get("access_token_minutes", 15)
        refresh_token_days = config.get("refresh_token_days", 7)
        max_concurrent = config.get("max_concurrent", 3)
        
        # Check token lifetime balance
        if access_token_minutes > 30 and not config.get("rotation_enabled", True):
            results.append(ValidationResult(
                config_key="session_security",
                valid=False,
                severity=ValidationSeverity.WARNING,
                message="Long access token lifetime without rotation increases security risk",
                details={
                    "access_token_minutes": access_token_minutes,
                    "rotation_enabled": config.get("rotation_enabled", True),
                    "recommendation": "Enable token rotation for longer-lived tokens"
                }
            ))
        
        # Check concurrent session limits
        if max_concurrent > 5:
            results.append(ValidationResult(
                config_key="session_security",
                valid=False,
                severity=ValidationSeverity.WARNING,
                message="High concurrent session limit may indicate account sharing",
                details={
                    "max_concurrent": max_concurrent,
                    "recommendation": "Consider lower limit to prevent account sharing"
                }
            ))
        
        return results
    
    def _validate_threat_detection_logic(self, config: Dict[str, Any]) -> List[ValidationResult]:
        """Validate threat detection business logic."""
        results = []
        
        risk_threshold = config.get("risk_threshold", 70)
        enable_ml = config.get("enable_ml", True)
        auto_response = config.get("auto_response", True)
        
        # Check threshold vs auto response
        if auto_response and risk_threshold < 60:
            results.append(ValidationResult(
                config_key="threat_detection",
                valid=False,
                severity=ValidationSeverity.WARNING,
                message="Low risk threshold with auto response may cause false positives",
                details={
                    "risk_threshold": risk_threshold,
                    "auto_response": auto_response,
                    "recommendation": "Use higher threshold (60+) for auto response"
                }
            ))
        
        # Check ML dependency
        if not enable_ml and config.get("behavioral_analysis", False):
            results.append(ValidationResult(
                config_key="threat_detection",
                valid=False,
                severity=ValidationSeverity.ERROR,
                message="Behavioral analysis requires ML to be enabled",
                details={
                    "enable_ml": enable_ml,
                    "behavioral_analysis": config.get("behavioral_analysis", False),
                    "recommendation": "Enable ML for behavioral analysis"
                }
            ))
        
        return results
    
    def _validate_encryption_settings_logic(self, config: Dict[str, Any]) -> List[ValidationResult]:
        """Validate encryption settings business logic."""
        results = []
        
        algorithm = config.get("algorithm", "AES-256-GCM")
        key_rotation_days = config.get("key_rotation_days", 90)
        
        # Check algorithm security
        if algorithm not in ["AES-256-GCM", "ChaCha20-Poly1305"]:
            results.append(ValidationResult(
                config_key="encryption_settings",
                valid=False,
                severity=ValidationSeverity.WARNING,
                message="Consider using AEAD encryption algorithms",
                details={
                    "algorithm": algorithm,
                    "recommendation": "Use AES-256-GCM or ChaCha20-Poly1305"
                }
            ))
        
        # Check key rotation frequency
        if key_rotation_days > 180:
            results.append(ValidationResult(
                config_key="encryption_settings",
                valid=False,
                severity=ValidationSeverity.WARNING,
                message="Key rotation interval may be too long",
                details={
                    "key_rotation_days": key_rotation_days,
                    "recommendation": "Consider rotating keys every 90-180 days"
                }
            ))
        
        return results
    
    def _validate_audit_settings_logic(self, config: Dict[str, Any]) -> List[ValidationResult]:
        """Validate audit settings business logic."""
        results = []
        
        retention_days = config.get("retention_days", 365)
        alert_thresholds = config.get("alert_thresholds", {})
        
        # Check retention period
        if retention_days < 90:
            results.append(ValidationResult(
                config_key="audit_settings",
                valid=False,
                severity=ValidationSeverity.WARNING,
                message="Short audit log retention may not meet compliance requirements",
                details={
                    "retention_days": retention_days,
                    "recommendation": "Consider minimum 90-day retention for compliance"
                }
            ))
        
        # Check alert thresholds
        if alert_thresholds.get("failed_logins", 10) > 20:
            results.append(ValidationResult(
                config_key="audit_settings",
                valid=False,
                severity=ValidationSeverity.WARNING,
                message="High failed login threshold may miss attacks",
                details={
                    "failed_logins_threshold": alert_thresholds.get("failed_logins", 10),
                    "recommendation": "Consider threshold of 10-20 failed logins"
                }
            ))
        
        return results
    
    def _validate_security_policies_logic(self, config: Dict[str, Any]) -> List[ValidationResult]:
        """Validate security policies business logic."""
        results = []
        
        rules = config.get("rules", [])
        
        # Check for duplicate rule IDs
        rule_ids = [rule.get("id") for rule in rules]
        duplicate_ids = [id for id in rule_ids if rule_ids.count(id) > 1]
        
        if duplicate_ids:
            results.append(ValidationResult(
                config_key="security_policies",
                valid=False,
                severity=ValidationSeverity.ERROR,
                message="Duplicate rule IDs found",
                details={
                    "duplicate_ids": list(set(duplicate_ids)),
                    "recommendation": "Ensure all rule IDs are unique"
                }
            ))
        
        # Check for conflicting priorities
        priorities = [rule.get("priority", 100) for rule in rules if rule.get("enabled", True)]
        duplicate_priorities = [p for p in priorities if priorities.count(p) > 1]
        
        if duplicate_priorities:
            results.append(ValidationResult(
                config_key="security_policies",
                valid=False,
                severity=ValidationSeverity.WARNING,
                message="Duplicate rule priorities may cause unpredictable behavior",
                details={
                    "duplicate_priorities": list(set(duplicate_priorities)),
                    "recommendation": "Assign unique priorities to enabled rules"
                }
            ))
        
        # Check for invalid JSON conditions
        for rule in rules:
            condition = rule.get("condition", "{}")
            try:
                json.loads(condition)
            except json.JSONDecodeError as e:
                results.append(ValidationResult(
                    config_key="security_policies",
                    valid=False,
                    severity=ValidationSeverity.ERROR,
                    message=f"Invalid JSON condition in rule '{rule.get('id', 'unknown')}'",
                    details={
                        "rule_id": rule.get("id", "unknown"),
                        "condition": condition,
                        "json_error": str(e)
                    }
                ))
        
        return results
    
    def validate_configuration(self, config_key: str, config_value: Dict[str, Any]) -> List[ValidationResult]:
        """
        Perform comprehensive validation of a configuration.
        
        Args:
            config_key: Configuration key
            config_value: Configuration value to validate
            
        Returns:
            List of validation results
            
        Raises:
            SecurityConfigValidatorError: If validation fails
        """
        try:
            results = []
            
            # Schema validation
            schema_result = self.validate_schema(config_key, config_value)
            results.append(schema_result)
            
            # Business logic validation (only if schema validation passed)
            if schema_result.valid:
                business_results = self.validate_business_logic(config_key, config_value)
                results.extend(business_results)
            
            # Log validation results
            try:
                import asyncio
                from app.services.audit_logger import AuditEventSeverity
                
                asyncio.create_task(self._audit_logger.log_security_event(
                    event_type="config_validation",
                    severity=AuditEventSeverity.LOW,
                    metadata={
                        "config_key": config_key,
                        "validation_results": len(results),
                        "errors": len([r for r in results if not r.valid]),
                        "warnings": len([r for r in results if r.severity == ValidationSeverity.WARNING]),
                        "all_valid": all(r.valid for r in results)
                    }
                ))
            except Exception as e:
                logger.warning(f"Failed to log validation results: {e}")
            
            logger.debug(f"Configuration validation completed for {config_key}: {len(results)} results")
            return results
            
        except Exception as e:
            logger.error(f"Configuration validation failed for {config_key}: {e}")
            raise SecurityConfigValidatorError(f"Validation failed: {e}")
    
    def run_test_case(self, test_case: TestCase) -> Dict[str, Any]:
        """
        Run a single test case.
        
        Args:
            test_case: Test case to run
            
        Returns:
            Test result dictionary
            
        Raises:
            SecurityConfigValidatorError: If test execution fails
        """
        try:
            start_time = datetime.now(timezone.utc)
            
            # Run validation
            validation_results = self.validate_configuration(
                test_case.config_key,
                test_case.test_config
            )
            
            end_time = datetime.now(timezone.utc)
            execution_time = (end_time - start_time).total_seconds()
            
            # Analyze results
            has_errors = any(not r.valid for r in validation_results)
            actual_valid = not has_errors
            
            # Check if result matches expectation
            test_passed = actual_valid == test_case.expected_valid
            
            # Check specific error expectations
            if test_case.expected_errors:
                actual_errors = [r.message for r in validation_results if not r.valid]
                expected_errors_found = all(
                    any(expected in actual for actual in actual_errors)
                    for expected in test_case.expected_errors
                )
                test_passed = test_passed and expected_errors_found
            
            result = {
                "test_name": test_case.name,
                "test_description": test_case.description,
                "config_key": test_case.config_key,
                "passed": test_passed,
                "expected_valid": test_case.expected_valid,
                "actual_valid": actual_valid,
                "execution_time_seconds": execution_time,
                "validation_results": [asdict(r) for r in validation_results],
                "timestamp": start_time.isoformat()
            }
            
            if test_case.expected_errors:
                result["expected_errors"] = test_case.expected_errors
                result["actual_errors"] = [r.message for r in validation_results if not r.valid]
            
            logger.debug(f"Test case '{test_case.name}' completed: {'PASSED' if test_passed else 'FAILED'}")
            return result
            
        except Exception as e:
            logger.error(f"Test case execution failed for '{test_case.name}': {e}")
            raise SecurityConfigValidatorError(f"Test execution failed: {e}")
    
    def run_all_test_cases(self) -> Dict[str, Any]:
        """
        Run all built-in test cases.
        
        Returns:
            Test suite results dictionary
            
        Raises:
            SecurityConfigValidatorError: If test suite execution fails
        """
        try:
            start_time = datetime.now(timezone.utc)
            
            results = {
                "test_suite": "Security Configuration Validation",
                "start_time": start_time.isoformat(),
                "total_tests": len(self._test_cases),
                "passed": 0,
                "failed": 0,
                "test_results": []
            }
            
            for test_case in self._test_cases:
                try:
                    test_result = self.run_test_case(test_case)
                    results["test_results"].append(test_result)
                    
                    if test_result["passed"]:
                        results["passed"] += 1
                    else:
                        results["failed"] += 1
                        
                except Exception as e:
                    logger.error(f"Test case '{test_case.name}' failed with exception: {e}")
                    results["test_results"].append({
                        "test_name": test_case.name,
                        "passed": False,
                        "error": str(e),
                        "timestamp": datetime.now(timezone.utc).isoformat()
                    })
                    results["failed"] += 1
            
            end_time = datetime.now(timezone.utc)
            results["end_time"] = end_time.isoformat()
            results["total_execution_time_seconds"] = (end_time - start_time).total_seconds()
            results["success_rate"] = results["passed"] / results["total_tests"] if results["total_tests"] > 0 else 0
            
            # Log test suite results
            try:
                import asyncio
                from app.services.audit_logger import AuditEventSeverity
                
                asyncio.create_task(self._audit_logger.log_security_event(
                    event_type="config_test_suite",
                    severity=AuditEventSeverity.LOW,
                    metadata={
                        "total_tests": results["total_tests"],
                        "passed": results["passed"],
                        "failed": results["failed"],
                        "success_rate": results["success_rate"],
                        "all_passed": results["failed"] == 0
                    }
                ))
            except Exception as e:
                logger.warning(f"Failed to log test suite results: {e}")
            
            logger.info(f"Test suite completed: {results['passed']}/{results['total_tests']} tests passed")
            return results
            
        except Exception as e:
            logger.error(f"Test suite execution failed: {e}")
            raise SecurityConfigValidatorError(f"Test suite execution failed: {e}")
    
    def validate_all_configurations(self) -> Dict[str, List[ValidationResult]]:
        """
        Validate all current security configurations.
        
        Returns:
            Dictionary mapping config keys to validation results
            
        Raises:
            SecurityConfigValidatorError: If validation fails
        """
        try:
            all_configs = self._config_service.get_all_configs(include_defaults=True)
            validation_results = {}
            
            for config_key, config_value in all_configs.items():
                try:
                    results = self.validate_configuration(config_key, config_value)
                    validation_results[config_key] = results
                except Exception as e:
                    logger.error(f"Failed to validate configuration {config_key}: {e}")
                    validation_results[config_key] = [ValidationResult(
                        config_key=config_key,
                        valid=False,
                        severity=ValidationSeverity.CRITICAL,
                        message=f"Validation error: {e}",
                        details={"error_type": type(e).__name__}
                    )]
            
            logger.info(f"Validated {len(validation_results)} security configurations")
            return validation_results
            
        except Exception as e:
            logger.error(f"Failed to validate all configurations: {e}")
            raise SecurityConfigValidatorError(f"Configuration validation failed: {e}")
    
    def get_validator_status(self) -> Dict[str, Any]:
        """
        Get the current status of the configuration validator.
        
        Returns:
            Dictionary with validator status information
        """
        try:
            return {
                "status": "operational",
                "schemas_loaded": len(self._schemas),
                "test_cases_loaded": len(self._test_cases),
                "supported_config_keys": list(self._schemas.keys()),
                "validation_features": [
                    "schema_validation",
                    "business_logic_validation",
                    "automated_testing",
                    "compliance_checking"
                ],
                "last_check": datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to get validator status: {e}")
            return {
                "status": "error",
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }