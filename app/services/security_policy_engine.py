"""
Advanced security policy engine with rule-based threat response.

This module provides a comprehensive policy engine for dynamic security
configuration management, rule-based threat response, and automated
security policy enforcement.
"""

import json
import logging
from typing import Dict, Any, Optional, List, Callable, Union
from datetime import datetime, timezone, timedelta
from enum import Enum
from dataclasses import dataclass, asdict
from app.services.security_config_service import SecurityConfigService, SecurityConfigServiceError
from app.services.audit_logger import AuditLogger

logger = logging.getLogger(__name__)


class PolicyAction(Enum):
    """Enumeration of policy actions."""
    ALLOW = "allow"
    DENY = "deny"
    CHALLENGE = "challenge"
    RATE_LIMIT = "rate_limit"
    BLOCK_IP = "block_ip"
    REQUIRE_MFA = "require_mfa"
    ESCALATE = "escalate"
    LOG_ONLY = "log_only"


class PolicySeverity(Enum):
    """Enumeration of policy severity levels."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class PolicyRule:
    """Data class representing a security policy rule."""
    id: str
    name: str
    description: str
    condition: str  # JSON expression for rule condition
    action: PolicyAction
    severity: PolicySeverity
    enabled: bool = True
    priority: int = 100  # Lower number = higher priority
    metadata: Dict[str, Any] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    
    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}
        if self.created_at is None:
            self.created_at = datetime.now(timezone.utc)
        if self.updated_at is None:
            self.updated_at = datetime.now(timezone.utc)


@dataclass
class PolicyContext:
    """Data class representing the context for policy evaluation."""
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    request_path: Optional[str] = None
    request_method: Optional[str] = None
    threat_score: int = 0
    device_fingerprint: Optional[Dict[str, Any]] = None
    geolocation: Optional[Dict[str, Any]] = None
    timestamp: Optional[datetime] = None
    additional_data: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.additional_data is None:
            self.additional_data = {}
        if self.timestamp is None:
            self.timestamp = datetime.now(timezone.utc)


@dataclass
class PolicyResult:
    """Data class representing the result of policy evaluation."""
    action: PolicyAction
    severity: PolicySeverity
    rule_id: str
    rule_name: str
    message: str
    metadata: Dict[str, Any] = None
    timestamp: Optional[datetime] = None
    
    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}
        if self.timestamp is None:
            self.timestamp = datetime.now(timezone.utc)


class SecurityPolicyEngineError(Exception):
    """Base exception for security policy engine operations."""
    pass


class SecurityPolicyEngine:
    """
    Advanced security policy engine with rule-based threat response.
    
    Features:
    - Dynamic policy rule management with hot-reload
    - Rule-based threat response with configurable actions
    - Policy versioning and rollback capabilities
    - Real-time policy evaluation and enforcement
    - Comprehensive audit logging and monitoring
    """
    
    def __init__(self, config_service: Optional[SecurityConfigService] = None,
                 audit_logger: Optional[AuditLogger] = None):
        """
        Initialize the security policy engine.
        
        Args:
            config_service: Optional SecurityConfigService instance
            audit_logger: Optional AuditLogger instance
        """
        self._config_service = config_service or SecurityConfigService()
        self._audit_logger = audit_logger or AuditLogger()
        self._policy_cache = {}
        self._cache_timestamp = None
        self._cache_ttl_seconds = 60  # 1 minute for policy cache
        self._policy_versions = {}
        
        # Built-in policy rules
        self._builtin_rules = self._initialize_builtin_rules()
        
        logger.info("SecurityPolicyEngine initialized with rule-based threat response")
    
    def _initialize_builtin_rules(self) -> List[PolicyRule]:
        """
        Initialize built-in security policy rules.
        
        Returns:
            List of built-in policy rules
        """
        return [
            PolicyRule(
                id="high_threat_score",
                name="High Threat Score Detection",
                description="Block requests with high threat scores",
                condition='{"threat_score": {"$gte": 80}}',
                action=PolicyAction.DENY,
                severity=PolicySeverity.HIGH,
                priority=10,
                metadata={"auto_generated": True, "category": "threat_detection"}
            ),
            PolicyRule(
                id="suspicious_ip_pattern",
                name="Suspicious IP Pattern Detection",
                description="Challenge requests from suspicious IP patterns",
                condition='{"ip_address": {"$regex": "^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.).*"}}',
                action=PolicyAction.CHALLENGE,
                severity=PolicySeverity.MEDIUM,
                priority=20,
                metadata={"auto_generated": True, "category": "network_security"}
            ),
            PolicyRule(
                id="multiple_failed_logins",
                name="Multiple Failed Login Attempts",
                description="Rate limit after multiple failed login attempts",
                condition='{"additional_data.failed_attempts": {"$gte": 3}}',
                action=PolicyAction.RATE_LIMIT,
                severity=PolicySeverity.MEDIUM,
                priority=15,
                metadata={"auto_generated": True, "category": "authentication"}
            ),
            PolicyRule(
                id="admin_endpoint_access",
                name="Administrative Endpoint Access",
                description="Require MFA for administrative endpoints",
                condition='{"request_path": {"$regex": "^/admin/.*"}}',
                action=PolicyAction.REQUIRE_MFA,
                severity=PolicySeverity.HIGH,
                priority=5,
                metadata={"auto_generated": True, "category": "authorization"}
            ),
            PolicyRule(
                id="unusual_geolocation",
                name="Unusual Geolocation Detection",
                description="Challenge requests from unusual geolocations",
                condition='{"geolocation.risk_score": {"$gte": 70}}',
                action=PolicyAction.CHALLENGE,
                severity=PolicySeverity.MEDIUM,
                priority=25,
                metadata={"auto_generated": True, "category": "geolocation"}
            ),
            PolicyRule(
                id="critical_threat_escalation",
                name="Critical Threat Escalation",
                description="Escalate critical threats for immediate response",
                condition='{"threat_score": {"$gte": 95}}',
                action=PolicyAction.ESCALATE,
                severity=PolicySeverity.CRITICAL,
                priority=1,
                metadata={"auto_generated": True, "category": "incident_response"}
            )
        ]
    
    def _is_cache_valid(self) -> bool:
        """Check if the policy cache is still valid."""
        if not self._cache_timestamp:
            return False
        
        age_seconds = (datetime.now(timezone.utc) - self._cache_timestamp).total_seconds()
        return age_seconds < self._cache_ttl_seconds
    
    def _evaluate_condition(self, condition: str, context: PolicyContext) -> bool:
        """
        Evaluate a policy rule condition against the given context.
        
        Args:
            condition: JSON condition expression
            context: Policy evaluation context
            
        Returns:
            True if condition matches, False otherwise
        """
        try:
            # Parse condition as JSON
            condition_obj = json.loads(condition)
            context_dict = asdict(context)
            
            # Simple condition evaluation (can be extended with more complex logic)
            return self._match_condition(condition_obj, context_dict)
            
        except Exception as e:
            logger.error(f"Failed to evaluate policy condition: {e}")
            return False
    
    def _match_condition(self, condition: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """
        Match a condition object against context data.
        
        Args:
            condition: Condition dictionary
            context: Context dictionary
            
        Returns:
            True if condition matches, False otherwise
        """
        for key, value in condition.items():
            if key not in context:
                return False
            
            context_value = context[key]
            
            if isinstance(value, dict):
                # Handle operators
                for operator, operand in value.items():
                    if operator == "$gte":
                        if not (isinstance(context_value, (int, float)) and context_value >= operand):
                            return False
                    elif operator == "$lte":
                        if not (isinstance(context_value, (int, float)) and context_value <= operand):
                            return False
                    elif operator == "$eq":
                        if context_value != operand:
                            return False
                    elif operator == "$ne":
                        if context_value == operand:
                            return False
                    elif operator == "$regex":
                        import re
                        if not (isinstance(context_value, str) and re.match(operand, context_value)):
                            return False
                    elif operator == "$in":
                        if context_value not in operand:
                            return False
                    elif operator == "$nin":
                        if context_value in operand:
                            return False
                    else:
                        logger.warning(f"Unknown operator: {operator}")
                        return False
            else:
                # Direct value comparison
                if context_value != value:
                    return False
        
        return True
    
    def load_policies(self, force_reload: bool = False) -> List[PolicyRule]:
        """
        Load security policies from configuration.
        
        Args:
            force_reload: Whether to force reload from database
            
        Returns:
            List of policy rules
            
        Raises:
            SecurityPolicyEngineError: If policy loading fails
        """
        try:
            # Check cache first
            if not force_reload and self._is_cache_valid() and self._policy_cache:
                logger.debug("Returning cached security policies")
                return list(self._policy_cache.values())
            
            # Load policies from configuration
            try:
                policy_config = self._config_service.get_config('security_policies', use_cache=False)
                custom_rules = []
                
                if policy_config and 'rules' in policy_config:
                    for rule_data in policy_config['rules']:
                        rule = PolicyRule(
                            id=rule_data['id'],
                            name=rule_data['name'],
                            description=rule_data['description'],
                            condition=rule_data['condition'],
                            action=PolicyAction(rule_data['action']),
                            severity=PolicySeverity(rule_data['severity']),
                            enabled=rule_data.get('enabled', True),
                            priority=rule_data.get('priority', 100),
                            metadata=rule_data.get('metadata', {}),
                            created_at=datetime.fromisoformat(rule_data.get('created_at', datetime.now(timezone.utc).isoformat())),
                            updated_at=datetime.fromisoformat(rule_data.get('updated_at', datetime.now(timezone.utc).isoformat()))
                        )
                        custom_rules.append(rule)
                
            except SecurityConfigServiceError:
                logger.info("No custom security policies found, using built-in rules only")
                custom_rules = []
            
            # Combine built-in and custom rules
            all_rules = self._builtin_rules + custom_rules
            
            # Sort by priority (lower number = higher priority)
            all_rules.sort(key=lambda r: r.priority)
            
            # Update cache
            self._policy_cache = {rule.id: rule for rule in all_rules if rule.enabled}
            self._cache_timestamp = datetime.now(timezone.utc)
            
            logger.info(f"Loaded {len(all_rules)} security policies ({len(custom_rules)} custom, {len(self._builtin_rules)} built-in)")
            return all_rules
            
        except Exception as e:
            logger.error(f"Failed to load security policies: {e}")
            raise SecurityPolicyEngineError(f"Policy loading failed: {e}")
    
    def evaluate_policies(self, context: PolicyContext) -> List[PolicyResult]:
        """
        Evaluate all security policies against the given context.
        
        Args:
            context: Policy evaluation context
            
        Returns:
            List of policy results for matching rules
            
        Raises:
            SecurityPolicyEngineError: If policy evaluation fails
        """
        try:
            # Load current policies
            policies = self.load_policies()
            
            results = []
            
            for policy in policies:
                if not policy.enabled:
                    continue
                
                # Evaluate policy condition
                if self._evaluate_condition(policy.condition, context):
                    result = PolicyResult(
                        action=policy.action,
                        severity=policy.severity,
                        rule_id=policy.id,
                        rule_name=policy.name,
                        message=f"Policy '{policy.name}' triggered",
                        metadata={
                            "rule_description": policy.description,
                            "rule_priority": policy.priority,
                            "rule_metadata": policy.metadata,
                            "context_summary": {
                                "user_id": context.user_id,
                                "ip_address": context.ip_address,
                                "threat_score": context.threat_score,
                                "request_path": context.request_path
                            }
                        }
                    )
                    results.append(result)
                    
                    # Log policy evaluation (async call needs to be handled properly)
                    try:
                        import asyncio
                        from app.services.audit_logger import AuditEventSeverity
                        
                        # Convert severity string to enum
                        severity_map = {
                            "low": AuditEventSeverity.LOW,
                            "medium": AuditEventSeverity.MEDIUM,
                            "high": AuditEventSeverity.HIGH,
                            "critical": AuditEventSeverity.CRITICAL
                        }
                        
                        severity_enum = severity_map.get(policy.severity.value, AuditEventSeverity.MEDIUM)
                        
                        # Create a task for async logging (fire and forget)
                        asyncio.create_task(self._audit_logger.log_security_event(
                            event_type="policy_evaluation",
                            severity=severity_enum,
                            user_id=context.user_id,
                            session_id=context.session_id,
                            ip_address=context.ip_address,
                            metadata={
                                "rule_id": policy.id,
                                "rule_name": policy.name,
                                "action": policy.action.value,
                                "context": asdict(context)
                            }
                        ))
                    except Exception as e:
                        logger.warning(f"Failed to log policy evaluation: {e}")
            
            logger.debug(f"Policy evaluation completed: {len(results)} rules triggered")
            return results
            
        except Exception as e:
            logger.error(f"Policy evaluation failed: {e}")
            raise SecurityPolicyEngineError(f"Policy evaluation failed: {e}")
    
    def get_primary_action(self, context: PolicyContext) -> Optional[PolicyResult]:
        """
        Get the primary action to take based on policy evaluation.
        
        Args:
            context: Policy evaluation context
            
        Returns:
            Primary policy result or None if no policies match
            
        Raises:
            SecurityPolicyEngineError: If policy evaluation fails
        """
        try:
            results = self.evaluate_policies(context)
            
            if not results:
                return None
            
            # Return the highest priority result (first in sorted list)
            primary_result = results[0]
            
            logger.debug(f"Primary policy action: {primary_result.action.value} from rule '{primary_result.rule_name}'")
            return primary_result
            
        except Exception as e:
            logger.error(f"Failed to get primary policy action: {e}")
            raise SecurityPolicyEngineError(f"Primary action evaluation failed: {e}")
    
    def add_policy_rule(self, rule: PolicyRule, updated_by: Optional[str] = None) -> bool:
        """
        Add a new security policy rule.
        
        Args:
            rule: Policy rule to add
            updated_by: User ID who added the rule
            
        Returns:
            True if rule was added successfully
            
        Raises:
            SecurityPolicyEngineError: If rule addition fails
        """
        try:
            # Load current policies
            current_config = {}
            try:
                current_config = self._config_service.get_config('security_policies', use_cache=False)
            except SecurityConfigServiceError:
                current_config = {'rules': [], 'version': 1}
            
            # Add new rule
            rule_dict = asdict(rule)
            rule_dict['created_at'] = rule.created_at.isoformat()
            rule_dict['updated_at'] = rule.updated_at.isoformat()
            rule_dict['action'] = rule.action.value
            rule_dict['severity'] = rule.severity.value
            
            current_config['rules'].append(rule_dict)
            current_config['version'] = current_config.get('version', 1) + 1
            current_config['updated_at'] = datetime.now(timezone.utc).isoformat()
            
            # Save updated configuration
            success = self._config_service.set_config(
                'security_policies',
                current_config,
                updated_by=updated_by
            )
            
            if success:
                # Clear cache to force reload
                self._policy_cache.clear()
                self._cache_timestamp = None
                
                # Log policy change
                try:
                    import asyncio
                    from app.services.audit_logger import AuditEventSeverity
                    
                    asyncio.create_task(self._audit_logger.log_security_event(
                        event_type="policy_rule_added",
                        severity=AuditEventSeverity.MEDIUM,
                        user_id=updated_by,
                        metadata={
                            "rule_id": rule.id,
                            "rule_name": rule.name,
                            "action": rule.action.value,
                            "severity": rule.severity.value
                        }
                    ))
                except Exception as e:
                    logger.warning(f"Failed to log policy rule addition: {e}")
                
                logger.info(f"Added security policy rule: {rule.name}")
                return True
            
            return False
            
        except Exception as e:
            logger.error(f"Failed to add policy rule {rule.id}: {e}")
            raise SecurityPolicyEngineError(f"Rule addition failed: {e}")
    
    def update_policy_rule(self, rule_id: str, updates: Dict[str, Any], 
                          updated_by: Optional[str] = None) -> bool:
        """
        Update an existing security policy rule.
        
        Args:
            rule_id: ID of the rule to update
            updates: Dictionary of updates to apply
            updated_by: User ID who updated the rule
            
        Returns:
            True if rule was updated successfully
            
        Raises:
            SecurityPolicyEngineError: If rule update fails
        """
        try:
            # Load current policies
            current_config = self._config_service.get_config('security_policies', use_cache=False)
            
            if not current_config or 'rules' not in current_config:
                raise SecurityPolicyEngineError(f"Policy rule not found: {rule_id}")
            
            # Find and update the rule
            rule_found = False
            for rule_dict in current_config['rules']:
                if rule_dict['id'] == rule_id:
                    rule_dict.update(updates)
                    rule_dict['updated_at'] = datetime.now(timezone.utc).isoformat()
                    rule_found = True
                    break
            
            if not rule_found:
                raise SecurityPolicyEngineError(f"Policy rule not found: {rule_id}")
            
            # Update version
            current_config['version'] = current_config.get('version', 1) + 1
            current_config['updated_at'] = datetime.now(timezone.utc).isoformat()
            
            # Save updated configuration
            success = self._config_service.set_config(
                'security_policies',
                current_config,
                updated_by=updated_by
            )
            
            if success:
                # Clear cache to force reload
                self._policy_cache.clear()
                self._cache_timestamp = None
                
                # Log policy change
                try:
                    import asyncio
                    from app.services.audit_logger import AuditEventSeverity
                    
                    asyncio.create_task(self._audit_logger.log_security_event(
                        event_type="policy_rule_updated",
                        severity=AuditEventSeverity.MEDIUM,
                        user_id=updated_by,
                        metadata={
                            "rule_id": rule_id,
                            "updates": updates
                        }
                    ))
                except Exception as e:
                    logger.warning(f"Failed to log policy rule update: {e}")
                
                logger.info(f"Updated security policy rule: {rule_id}")
                return True
            
            return False
            
        except Exception as e:
            logger.error(f"Failed to update policy rule {rule_id}: {e}")
            raise SecurityPolicyEngineError(f"Rule update failed: {e}")
    
    def delete_policy_rule(self, rule_id: str, updated_by: Optional[str] = None) -> bool:
        """
        Delete a security policy rule.
        
        Args:
            rule_id: ID of the rule to delete
            updated_by: User ID who deleted the rule
            
        Returns:
            True if rule was deleted successfully
            
        Raises:
            SecurityPolicyEngineError: If rule deletion fails
        """
        try:
            # Load current policies
            current_config = self._config_service.get_config('security_policies', use_cache=False)
            
            if not current_config or 'rules' not in current_config:
                raise SecurityPolicyEngineError(f"Policy rule not found: {rule_id}")
            
            # Find and remove the rule
            original_count = len(current_config['rules'])
            current_config['rules'] = [
                rule for rule in current_config['rules'] 
                if rule['id'] != rule_id
            ]
            
            if len(current_config['rules']) == original_count:
                raise SecurityPolicyEngineError(f"Policy rule not found: {rule_id}")
            
            # Update version
            current_config['version'] = current_config.get('version', 1) + 1
            current_config['updated_at'] = datetime.now(timezone.utc).isoformat()
            
            # Save updated configuration
            success = self._config_service.set_config(
                'security_policies',
                current_config,
                updated_by=updated_by
            )
            
            if success:
                # Clear cache to force reload
                self._policy_cache.clear()
                self._cache_timestamp = None
                
                # Log policy change
                try:
                    import asyncio
                    from app.services.audit_logger import AuditEventSeverity
                    
                    asyncio.create_task(self._audit_logger.log_security_event(
                        event_type="policy_rule_deleted",
                        severity=AuditEventSeverity.MEDIUM,
                        user_id=updated_by,
                        metadata={
                            "rule_id": rule_id
                        }
                    ))
                except Exception as e:
                    logger.warning(f"Failed to log policy rule deletion: {e}")
                
                logger.info(f"Deleted security policy rule: {rule_id}")
                return True
            
            return False
            
        except Exception as e:
            logger.error(f"Failed to delete policy rule {rule_id}: {e}")
            raise SecurityPolicyEngineError(f"Rule deletion failed: {e}")
    
    def get_policy_versions(self) -> List[Dict[str, Any]]:
        """
        Get all versions of security policies.
        
        Returns:
            List of policy versions with metadata
            
        Raises:
            SecurityPolicyEngineError: If version retrieval fails
        """
        try:
            # Get configuration history
            history = self._config_service.get_config_history('security_policies', limit=50)
            
            versions = []
            for entry in history:
                versions.append({
                    'version': entry.get('version', 'unknown'),
                    'timestamp': entry['timestamp'],
                    'updated_by': entry['updated_by'],
                    'success': entry['success'],
                    'action': entry.get('action', 'unknown')
                })
            
            logger.debug(f"Retrieved {len(versions)} policy versions")
            return versions
            
        except Exception as e:
            logger.error(f"Failed to get policy versions: {e}")
            raise SecurityPolicyEngineError(f"Version retrieval failed: {e}")
    
    def rollback_policies(self, target_version: int, updated_by: Optional[str] = None) -> bool:
        """
        Rollback security policies to a previous version.
        
        Args:
            target_version: Version number to rollback to
            updated_by: User ID who initiated the rollback
            
        Returns:
            True if rollback was successful
            
        Raises:
            SecurityPolicyEngineError: If rollback fails
        """
        try:
            # This is a simplified rollback implementation
            # In a production system, you would store full policy snapshots
            logger.warning(f"Policy rollback to version {target_version} requested but not fully implemented")
            
            # Log rollback attempt
            try:
                import asyncio
                from app.services.audit_logger import AuditEventSeverity
                
                asyncio.create_task(self._audit_logger.log_security_event(
                    event_type="policy_rollback_attempted",
                    severity=AuditEventSeverity.HIGH,
                    user_id=updated_by,
                    metadata={
                        "target_version": target_version,
                        "reason": "Rollback functionality not fully implemented"
                    }
                ))
            except Exception as e:
                logger.warning(f"Failed to log rollback attempt: {e}")
            
            raise SecurityPolicyEngineError("Policy rollback functionality not fully implemented")
            
        except Exception as e:
            logger.error(f"Failed to rollback policies to version {target_version}: {e}")
            raise SecurityPolicyEngineError(f"Policy rollback failed: {e}")
    
    def validate_policy_rule(self, rule: PolicyRule) -> Dict[str, Any]:
        """
        Validate a security policy rule.
        
        Args:
            rule: Policy rule to validate
            
        Returns:
            Validation result dictionary
            
        Raises:
            SecurityPolicyEngineError: If validation fails
        """
        try:
            validation_result = {
                'valid': True,
                'errors': [],
                'warnings': []
            }
            
            # Validate rule ID
            if not rule.id or not isinstance(rule.id, str):
                validation_result['valid'] = False
                validation_result['errors'].append("Rule ID must be a non-empty string")
            
            # Validate rule name
            if not rule.name or not isinstance(rule.name, str):
                validation_result['valid'] = False
                validation_result['errors'].append("Rule name must be a non-empty string")
            
            # Validate condition syntax
            try:
                json.loads(rule.condition)
            except json.JSONDecodeError as e:
                validation_result['valid'] = False
                validation_result['errors'].append(f"Invalid condition JSON: {e}")
            
            # Validate action
            if not isinstance(rule.action, PolicyAction):
                validation_result['valid'] = False
                validation_result['errors'].append("Invalid policy action")
            
            # Validate severity
            if not isinstance(rule.severity, PolicySeverity):
                validation_result['valid'] = False
                validation_result['errors'].append("Invalid policy severity")
            
            # Validate priority
            if not isinstance(rule.priority, int) or rule.priority < 0:
                validation_result['valid'] = False
                validation_result['errors'].append("Priority must be a non-negative integer")
            
            # Check for potential conflicts with existing rules
            existing_policies = self.load_policies()
            for existing_rule in existing_policies:
                if existing_rule.id == rule.id and existing_rule != rule:
                    validation_result['warnings'].append(f"Rule ID '{rule.id}' already exists")
                
                if (existing_rule.condition == rule.condition and 
                    existing_rule.priority == rule.priority and 
                    existing_rule.id != rule.id):
                    validation_result['warnings'].append(
                        f"Similar rule exists: '{existing_rule.name}' with same condition and priority"
                    )
            
            logger.debug(f"Policy rule validation completed for {rule.id}: {'valid' if validation_result['valid'] else 'invalid'}")
            return validation_result
            
        except Exception as e:
            logger.error(f"Failed to validate policy rule {rule.id}: {e}")
            raise SecurityPolicyEngineError(f"Rule validation failed: {e}")
    
    def test_policy_rule(self, rule: PolicyRule, test_contexts: List[PolicyContext]) -> Dict[str, Any]:
        """
        Test a security policy rule against multiple contexts.
        
        Args:
            rule: Policy rule to test
            test_contexts: List of test contexts
            
        Returns:
            Test results dictionary
            
        Raises:
            SecurityPolicyEngineError: If testing fails
        """
        try:
            test_results = {
                'rule_id': rule.id,
                'rule_name': rule.name,
                'total_tests': len(test_contexts),
                'matches': 0,
                'test_details': []
            }
            
            for i, context in enumerate(test_contexts):
                try:
                    matches = self._evaluate_condition(rule.condition, context)
                    
                    test_detail = {
                        'test_index': i,
                        'matches': matches,
                        'context_summary': {
                            'user_id': context.user_id,
                            'ip_address': context.ip_address,
                            'threat_score': context.threat_score,
                            'request_path': context.request_path
                        }
                    }
                    
                    if matches:
                        test_results['matches'] += 1
                        test_detail['expected_action'] = rule.action.value
                        test_detail['expected_severity'] = rule.severity.value
                    
                    test_results['test_details'].append(test_detail)
                    
                except Exception as e:
                    test_results['test_details'].append({
                        'test_index': i,
                        'error': str(e),
                        'matches': False
                    })
            
            test_results['match_rate'] = test_results['matches'] / test_results['total_tests'] if test_results['total_tests'] > 0 else 0
            
            logger.debug(f"Policy rule testing completed for {rule.id}: {test_results['matches']}/{test_results['total_tests']} matches")
            return test_results
            
        except Exception as e:
            logger.error(f"Failed to test policy rule {rule.id}: {e}")
            raise SecurityPolicyEngineError(f"Rule testing failed: {e}")
    
    def get_engine_status(self) -> Dict[str, Any]:
        """
        Get the current status of the security policy engine.
        
        Returns:
            Dictionary with engine status information
        """
        try:
            policies = self.load_policies()
            
            return {
                "status": "operational",
                "total_policies": len(policies),
                "enabled_policies": len([p for p in policies if p.enabled]),
                "builtin_policies": len(self._builtin_rules),
                "cache_valid": self._is_cache_valid(),
                "cache_ttl_seconds": self._cache_ttl_seconds,
                "last_cache_update": self._cache_timestamp.isoformat() if self._cache_timestamp else None,
                "policy_actions": [action.value for action in PolicyAction],
                "policy_severities": [severity.value for severity in PolicySeverity]
            }
            
        except Exception as e:
            logger.error(f"Failed to get engine status: {e}")
            return {
                "status": "error",
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
    
    def hot_reload_policies(self) -> bool:
        """
        Hot-reload security policies without restarting the service.
        
        Returns:
            True if hot-reload was successful
            
        Raises:
            SecurityPolicyEngineError: If hot-reload fails
        """
        try:
            # Clear cache to force reload
            self._policy_cache.clear()
            self._cache_timestamp = None
            
            # Load fresh policies
            policies = self.load_policies(force_reload=True)
            
            # Log hot-reload event
            try:
                import asyncio
                from app.services.audit_logger import AuditEventSeverity
                
                asyncio.create_task(self._audit_logger.log_security_event(
                    event_type="policy_hot_reload",
                    severity=AuditEventSeverity.MEDIUM,
                    metadata={
                        "policies_loaded": len(policies),
                        "timestamp": datetime.now(timezone.utc).isoformat()
                    }
                ))
            except Exception as e:
                logger.warning(f"Failed to log hot-reload event: {e}")
            
            logger.info(f"Security policies hot-reloaded: {len(policies)} policies loaded")
            return True
            
        except Exception as e:
            logger.error(f"Failed to hot-reload security policies: {e}")
            raise SecurityPolicyEngineError(f"Hot-reload failed: {e}")