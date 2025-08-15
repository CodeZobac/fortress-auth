"""
Security Policy Engine with Rule-Based Threat Response

This module provides a comprehensive policy engine for automated security
responses based on configurable rules and threat intelligence.
"""

import asyncio
import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Callable, Union
from dataclasses import dataclass, asdict
from enum import Enum
import re
from pathlib import Path

logger = logging.getLogger(__name__)


class PolicyAction(Enum):
    """Available policy actions"""
    ALLOW = "allow"
    DENY = "deny"
    CHALLENGE = "challenge"
    RATE_LIMIT = "rate_limit"
    BLOCK_IP = "block_ip"
    REQUIRE_MFA = "require_mfa"
    LOCK_ACCOUNT = "lock_account"
    ALERT = "alert"
    LOG = "log"
    QUARANTINE = "quarantine"


class ThreatLevel(Enum):
    """Threat severity levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RuleOperator(Enum):
    """Rule condition operators"""
    EQUALS = "eq"
    NOT_EQUALS = "ne"
    GREATER_THAN = "gt"
    LESS_THAN = "lt"
    GREATER_EQUAL = "ge"
    LESS_EQUAL = "le"
    CONTAINS = "contains"
    NOT_CONTAINS = "not_contains"
    REGEX = "regex"
    IN = "in"
    NOT_IN = "not_in"


@dataclass
class PolicyCondition:
    """Policy rule condition"""
    field: str
    operator: RuleOperator
    value: Any
    case_sensitive: bool = True


@dataclass
class PolicyRule:
    """Security policy rule definition"""
    id: str
    name: str
    description: str
    conditions: List[PolicyCondition]
    actions: List[PolicyAction]
    priority: int
    enabled: bool = True
    threat_level: ThreatLevel = ThreatLevel.MEDIUM
    cooldown_seconds: int = 0
    max_triggers_per_hour: int = 100
    metadata: Dict[str, Any] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


@dataclass
class PolicyExecution:
    """Policy execution result"""
    rule_id: str
    rule_name: str
    actions_taken: List[PolicyAction]
    threat_level: ThreatLevel
    execution_time: datetime
    context: Dict[str, Any]
    success: bool
    error_message: Optional[str] = None


@dataclass
class ThreatContext:
    """Threat analysis context"""
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    endpoint: Optional[str] = None
    method: Optional[str] = None
    timestamp: Optional[datetime] = None
    geolocation: Optional[Dict[str, Any]] = None
    device_fingerprint: Optional[Dict[str, Any]] = None
    threat_score: int = 0
    failed_attempts: int = 0
    suspicious_patterns: List[str] = None
    threat_indicators: Dict[str, Any] = None


class PolicyEngine:
    """
    Rule-based security policy engine for automated threat response
    """
    
    def __init__(self, config_dir: str = "config/policies"):
        self.config_dir = Path(config_dir)
        self.config_dir.mkdir(parents=True, exist_ok=True)
        
        self._rules: Dict[str, PolicyRule] = {}
        self._execution_history: List[PolicyExecution] = []
        self._rule_triggers: Dict[str, List[datetime]] = {}
        self._action_handlers: Dict[PolicyAction, Callable] = {}
        self._global_cooldowns: Dict[str, datetime] = {}
        
        # Initialize default rules and handlers
        self._initialize_default_rules()
        self._register_default_handlers()
    
    def _initialize_default_rules(self):
        """Initialize default security policy rules"""
        default_rules = [
            PolicyRule(
                id="brute_force_protection",
                name="Brute Force Attack Protection",
                description="Detect and block brute force login attempts",
                conditions=[
                    PolicyCondition("failed_attempts", RuleOperator.GREATER_EQUAL, 5),
                    PolicyCondition("time_window_minutes", RuleOperator.LESS_EQUAL, 15)
                ],
                actions=[PolicyAction.LOCK_ACCOUNT, PolicyAction.BLOCK_IP, PolicyAction.ALERT],
                priority=1,
                threat_level=ThreatLevel.HIGH,
                cooldown_seconds=1800,  # 30 minutes
                max_triggers_per_hour=10
            ),
            PolicyRule(
                id="credential_stuffing_detection",
                name="Credential Stuffing Detection",
                description="Detect credential stuffing attacks across multiple accounts",
                conditions=[
                    PolicyCondition("unique_usernames_per_ip", RuleOperator.GREATER_THAN, 10),
                    PolicyCondition("time_window_minutes", RuleOperator.LESS_EQUAL, 60)
                ],
                actions=[PolicyAction.BLOCK_IP, PolicyAction.CHALLENGE, PolicyAction.ALERT],
                priority=2,
                threat_level=ThreatLevel.HIGH,
                cooldown_seconds=3600,  # 1 hour
                max_triggers_per_hour=5
            ),
            PolicyRule(
                id="suspicious_location",
                name="Suspicious Location Access",
                description="Detect login attempts from unusual locations",
                conditions=[
                    PolicyCondition("location_risk_score", RuleOperator.GREATER_THAN, 70),
                    PolicyCondition("location_change_distance_km", RuleOperator.GREATER_THAN, 1000)
                ],
                actions=[PolicyAction.REQUIRE_MFA, PolicyAction.ALERT, PolicyAction.LOG],
                priority=3,
                threat_level=ThreatLevel.MEDIUM,
                cooldown_seconds=300,  # 5 minutes
                max_triggers_per_hour=20
            ),
            PolicyRule(
                id="device_anomaly",
                name="Device Anomaly Detection",
                description="Detect unusual device characteristics or changes",
                conditions=[
                    PolicyCondition("device_risk_score", RuleOperator.GREATER_THAN, 80),
                    PolicyCondition("device_fingerprint_match", RuleOperator.EQUALS, False)
                ],
                actions=[PolicyAction.CHALLENGE, PolicyAction.LOG],
                priority=4,
                threat_level=ThreatLevel.MEDIUM,
                cooldown_seconds=600,  # 10 minutes
                max_triggers_per_hour=30
            ),
            PolicyRule(
                id="high_threat_score",
                name="High Threat Score Response",
                description="Respond to high overall threat scores",
                conditions=[
                    PolicyCondition("threat_score", RuleOperator.GREATER_EQUAL, 90)
                ],
                actions=[PolicyAction.DENY, PolicyAction.ALERT, PolicyAction.QUARANTINE],
                priority=0,  # Highest priority
                threat_level=ThreatLevel.CRITICAL,
                cooldown_seconds=0,  # No cooldown for critical threats
                max_triggers_per_hour=1000
            ),
            PolicyRule(
                id="password_spray_detection",
                name="Password Spray Attack Detection",
                description="Detect password spray attacks using common passwords",
                conditions=[
                    PolicyCondition("common_password_attempts", RuleOperator.GREATER_THAN, 20),
                    PolicyCondition("unique_ips", RuleOperator.GREATER_THAN, 5),
                    PolicyCondition("time_window_minutes", RuleOperator.LESS_EQUAL, 30)
                ],
                actions=[PolicyAction.RATE_LIMIT, PolicyAction.ALERT, PolicyAction.LOG],
                priority=2,
                threat_level=ThreatLevel.HIGH,
                cooldown_seconds=1800,
                max_triggers_per_hour=3
            ),
            PolicyRule(
                id="session_hijacking_detection",
                name="Session Hijacking Detection",
                description="Detect potential session hijacking attempts",
                conditions=[
                    PolicyCondition("ip_change_suspicious", RuleOperator.EQUALS, True),
                    PolicyCondition("user_agent_change", RuleOperator.EQUALS, True),
                    PolicyCondition("session_age_minutes", RuleOperator.LESS_THAN, 30)
                ],
                actions=[PolicyAction.DENY, PolicyAction.REQUIRE_MFA, PolicyAction.ALERT],
                priority=1,
                threat_level=ThreatLevel.HIGH,
                cooldown_seconds=900,
                max_triggers_per_hour=10
            )
        ]
        
        for rule in default_rules:
            rule.created_at = datetime.now(timezone.utc)
            rule.updated_at = rule.created_at
            rule.metadata = rule.metadata or {}
            self._rules[rule.id] = rule
        
        # Save rules to files
        self._save_all_rules()
    
    def _register_default_handlers(self):
        """Register default action handlers"""
        self._action_handlers = {
            PolicyAction.ALLOW: self._handle_allow,
            PolicyAction.DENY: self._handle_deny,
            PolicyAction.CHALLENGE: self._handle_challenge,
            PolicyAction.RATE_LIMIT: self._handle_rate_limit,
            PolicyAction.BLOCK_IP: self._handle_block_ip,
            PolicyAction.REQUIRE_MFA: self._handle_require_mfa,
            PolicyAction.LOCK_ACCOUNT: self._handle_lock_account,
            PolicyAction.ALERT: self._handle_alert,
            PolicyAction.LOG: self._handle_log,
            PolicyAction.QUARANTINE: self._handle_quarantine
        }
    
    async def evaluate_threat(self, context: ThreatContext) -> List[PolicyExecution]:
        """
        Evaluate threat context against all active policy rules
        
        Args:
            context: Threat analysis context
            
        Returns:
            List of policy executions performed
        """
        executions = []
        
        # Sort rules by priority (lower number = higher priority)
        sorted_rules = sorted(self._rules.values(), key=lambda r: r.priority)
        
        for rule in sorted_rules:
            if not rule.enabled:
                continue
            
            # Check cooldown
            if self._is_rule_in_cooldown(rule.id):
                continue
            
            # Check rate limiting
            if not self._check_rate_limit(rule.id, rule.max_triggers_per_hour):
                continue
            
            # Evaluate conditions
            if await self._evaluate_conditions(rule.conditions, context):
                execution = await self._execute_rule(rule, context)
                executions.append(execution)
                
                # Update cooldown if specified
                if rule.cooldown_seconds > 0:
                    self._set_rule_cooldown(rule.id, rule.cooldown_seconds)
                
                # For critical threats, stop processing other rules
                if rule.threat_level == ThreatLevel.CRITICAL:
                    break
        
        return executions
    
    async def _evaluate_conditions(self, conditions: List[PolicyCondition], 
                                 context: ThreatContext) -> bool:
        """
        Evaluate all conditions for a rule
        
        Args:
            conditions: List of conditions to evaluate
            context: Threat context
            
        Returns:
            True if all conditions are met
        """
        context_dict = asdict(context)
        
        for condition in conditions:
            if not await self._evaluate_single_condition(condition, context_dict):
                return False
        
        return True
    
    async def _evaluate_single_condition(self, condition: PolicyCondition, 
                                       context_dict: Dict[str, Any]) -> bool:
        """
        Evaluate a single condition
        
        Args:
            condition: Condition to evaluate
            context_dict: Context as dictionary
            
        Returns:
            True if condition is met
        """
        field_value = context_dict.get(condition.field)
        condition_value = condition.value
        
        if field_value is None:
            return False
        
        # Handle case sensitivity for string comparisons
        if isinstance(field_value, str) and isinstance(condition_value, str):
            if not condition.case_sensitive:
                field_value = field_value.lower()
                condition_value = condition_value.lower()
        
        try:
            if condition.operator == RuleOperator.EQUALS:
                return field_value == condition_value
            elif condition.operator == RuleOperator.NOT_EQUALS:
                return field_value != condition_value
            elif condition.operator == RuleOperator.GREATER_THAN:
                return field_value > condition_value
            elif condition.operator == RuleOperator.LESS_THAN:
                return field_value < condition_value
            elif condition.operator == RuleOperator.GREATER_EQUAL:
                return field_value >= condition_value
            elif condition.operator == RuleOperator.LESS_EQUAL:
                return field_value <= condition_value
            elif condition.operator == RuleOperator.CONTAINS:
                return condition_value in str(field_value)
            elif condition.operator == RuleOperator.NOT_CONTAINS:
                return condition_value not in str(field_value)
            elif condition.operator == RuleOperator.REGEX:
                return bool(re.search(condition_value, str(field_value)))
            elif condition.operator == RuleOperator.IN:
                return field_value in condition_value
            elif condition.operator == RuleOperator.NOT_IN:
                return field_value not in condition_value
            else:
                logger.warning(f"Unknown operator: {condition.operator}")
                return False
                
        except Exception as e:
            logger.error(f"Error evaluating condition {condition.field} {condition.operator} {condition_value}: {e}")
            return False
    
    async def _execute_rule(self, rule: PolicyRule, context: ThreatContext) -> PolicyExecution:
        """
        Execute a policy rule's actions
        
        Args:
            rule: Policy rule to execute
            context: Threat context
            
        Returns:
            Policy execution result
        """
        execution = PolicyExecution(
            rule_id=rule.id,
            rule_name=rule.name,
            actions_taken=[],
            threat_level=rule.threat_level,
            execution_time=datetime.now(timezone.utc),
            context=asdict(context),
            success=True
        )
        
        try:
            for action in rule.actions:
                if action in self._action_handlers:
                    await self._action_handlers[action](context, rule)
                    execution.actions_taken.append(action)
                else:
                    logger.warning(f"No handler registered for action: {action}")
            
            # Record trigger
            self._record_rule_trigger(rule.id)
            
        except Exception as e:
            execution.success = False
            execution.error_message = str(e)
            logger.error(f"Error executing rule {rule.id}: {e}")
        
        # Store execution history
        self._execution_history.append(execution)
        
        # Limit history size
        if len(self._execution_history) > 10000:
            self._execution_history = self._execution_history[-5000:]
        
        return execution
    
    def _is_rule_in_cooldown(self, rule_id: str) -> bool:
        """Check if rule is in cooldown period"""
        if rule_id not in self._global_cooldowns:
            return False
        
        return datetime.now(timezone.utc) < self._global_cooldowns[rule_id]
    
    def _set_rule_cooldown(self, rule_id: str, cooldown_seconds: int):
        """Set cooldown for a rule"""
        self._global_cooldowns[rule_id] = datetime.now(timezone.utc) + timedelta(seconds=cooldown_seconds)
    
    def _check_rate_limit(self, rule_id: str, max_triggers_per_hour: int) -> bool:
        """Check if rule is within rate limit"""
        if rule_id not in self._rule_triggers:
            return True
        
        # Clean old triggers (older than 1 hour)
        cutoff_time = datetime.now(timezone.utc) - timedelta(hours=1)
        self._rule_triggers[rule_id] = [
            trigger for trigger in self._rule_triggers[rule_id] 
            if trigger > cutoff_time
        ]
        
        return len(self._rule_triggers[rule_id]) < max_triggers_per_hour
    
    def _record_rule_trigger(self, rule_id: str):
        """Record a rule trigger for rate limiting"""
        if rule_id not in self._rule_triggers:
            self._rule_triggers[rule_id] = []
        
        self._rule_triggers[rule_id].append(datetime.now(timezone.utc))
    
    # Action Handlers
    async def _handle_allow(self, context: ThreatContext, rule: PolicyRule):
        """Handle ALLOW action"""
        logger.info(f"Policy {rule.name}: ALLOW for {context.ip_address}")
    
    async def _handle_deny(self, context: ThreatContext, rule: PolicyRule):
        """Handle DENY action"""
        logger.warning(f"Policy {rule.name}: DENY for {context.ip_address}")
        # In a real implementation, this would integrate with the auth system
    
    async def _handle_challenge(self, context: ThreatContext, rule: PolicyRule):
        """Handle CHALLENGE action (e.g., CAPTCHA)"""
        logger.info(f"Policy {rule.name}: CHALLENGE for {context.ip_address}")
        # Implement CAPTCHA or additional verification
    
    async def _handle_rate_limit(self, context: ThreatContext, rule: PolicyRule):
        """Handle RATE_LIMIT action"""
        logger.info(f"Policy {rule.name}: RATE_LIMIT for {context.ip_address}")
        # Implement rate limiting logic
    
    async def _handle_block_ip(self, context: ThreatContext, rule: PolicyRule):
        """Handle BLOCK_IP action"""
        logger.warning(f"Policy {rule.name}: BLOCK_IP {context.ip_address}")
        # Implement IP blocking logic
    
    async def _handle_require_mfa(self, context: ThreatContext, rule: PolicyRule):
        """Handle REQUIRE_MFA action"""
        logger.info(f"Policy {rule.name}: REQUIRE_MFA for user {context.user_id}")
        # Implement MFA requirement
    
    async def _handle_lock_account(self, context: ThreatContext, rule: PolicyRule):
        """Handle LOCK_ACCOUNT action"""
        logger.warning(f"Policy {rule.name}: LOCK_ACCOUNT for user {context.user_id}")
        # Implement account locking logic
    
    async def _handle_alert(self, context: ThreatContext, rule: PolicyRule):
        """Handle ALERT action"""
        logger.critical(f"SECURITY ALERT - Policy {rule.name}: {context.ip_address}")
        # Implement alerting system (email, Slack, etc.)
    
    async def _handle_log(self, context: ThreatContext, rule: PolicyRule):
        """Handle LOG action"""
        logger.info(f"Policy {rule.name}: LOG event for {context.ip_address}")
        # Additional structured logging
    
    async def _handle_quarantine(self, context: ThreatContext, rule: PolicyRule):
        """Handle QUARANTINE action"""
        logger.critical(f"Policy {rule.name}: QUARANTINE {context.ip_address}")
        # Implement quarantine logic
    
    def register_action_handler(self, action: PolicyAction, handler: Callable):
        """Register custom action handler"""
        self._action_handlers[action] = handler
    
    def add_rule(self, rule: PolicyRule) -> bool:
        """
        Add a new policy rule
        
        Args:
            rule: Policy rule to add
            
        Returns:
            True if successful
        """
        try:
            rule.created_at = datetime.now(timezone.utc)
            rule.updated_at = rule.created_at
            self._rules[rule.id] = rule
            self._save_rule(rule)
            logger.info(f"Added policy rule: {rule.name}")
            return True
        except Exception as e:
            logger.error(f"Error adding rule {rule.id}: {e}")
            return False
    
    def update_rule(self, rule_id: str, updates: Dict[str, Any]) -> bool:
        """
        Update an existing policy rule
        
        Args:
            rule_id: ID of rule to update
            updates: Dictionary of updates to apply
            
        Returns:
            True if successful
        """
        if rule_id not in self._rules:
            return False
        
        try:
            rule = self._rules[rule_id]
            
            # Apply updates
            for key, value in updates.items():
                if hasattr(rule, key):
                    setattr(rule, key, value)
            
            rule.updated_at = datetime.now(timezone.utc)
            self._save_rule(rule)
            logger.info(f"Updated policy rule: {rule.name}")
            return True
        except Exception as e:
            logger.error(f"Error updating rule {rule_id}: {e}")
            return False
    
    def delete_rule(self, rule_id: str) -> bool:
        """
        Delete a policy rule
        
        Args:
            rule_id: ID of rule to delete
            
        Returns:
            True if successful
        """
        if rule_id not in self._rules:
            return False
        
        try:
            rule_name = self._rules[rule_id].name
            del self._rules[rule_id]
            
            # Delete rule file
            rule_file = self.config_dir / f"{rule_id}.json"
            if rule_file.exists():
                rule_file.unlink()
            
            logger.info(f"Deleted policy rule: {rule_name}")
            return True
        except Exception as e:
            logger.error(f"Error deleting rule {rule_id}: {e}")
            return False
    
    def get_rule(self, rule_id: str) -> Optional[PolicyRule]:
        """Get a policy rule by ID"""
        return self._rules.get(rule_id)
    
    def list_rules(self, enabled_only: bool = False) -> List[PolicyRule]:
        """List all policy rules"""
        rules = list(self._rules.values())
        if enabled_only:
            rules = [rule for rule in rules if rule.enabled]
        return sorted(rules, key=lambda r: r.priority)
    
    def get_execution_history(self, limit: int = 100) -> List[PolicyExecution]:
        """Get recent policy execution history"""
        return self._execution_history[-limit:]
    
    def get_rule_statistics(self) -> Dict[str, Any]:
        """Get statistics about rule executions"""
        stats = {
            "total_rules": len(self._rules),
            "enabled_rules": len([r for r in self._rules.values() if r.enabled]),
            "total_executions": len(self._execution_history),
            "executions_by_rule": {},
            "executions_by_threat_level": {},
            "success_rate": 0
        }
        
        successful_executions = 0
        for execution in self._execution_history:
            # Count by rule
            if execution.rule_id not in stats["executions_by_rule"]:
                stats["executions_by_rule"][execution.rule_id] = 0
            stats["executions_by_rule"][execution.rule_id] += 1
            
            # Count by threat level
            threat_level = execution.threat_level.value
            if threat_level not in stats["executions_by_threat_level"]:
                stats["executions_by_threat_level"][threat_level] = 0
            stats["executions_by_threat_level"][threat_level] += 1
            
            # Count successful executions
            if execution.success:
                successful_executions += 1
        
        if len(self._execution_history) > 0:
            stats["success_rate"] = successful_executions / len(self._execution_history)
        
        return stats
    
    def _save_rule(self, rule: PolicyRule):
        """Save rule to file"""
        rule_file = self.config_dir / f"{rule.id}.json"
        rule_data = asdict(rule)
        
        # Convert datetime objects to strings
        for key, value in rule_data.items():
            if isinstance(value, datetime):
                rule_data[key] = value.isoformat()
        
        with open(rule_file, 'w') as f:
            json.dump(rule_data, f, indent=2, default=str)
    
    def _save_all_rules(self):
        """Save all rules to files"""
        for rule in self._rules.values():
            self._save_rule(rule)
    
    def load_rules_from_files(self):
        """Load rules from configuration files"""
        for rule_file in self.config_dir.glob("*.json"):
            if rule_file.stem.endswith("_versions"):
                continue
            
            try:
                with open(rule_file, 'r') as f:
                    rule_data = json.load(f)
                
                # Convert string dates back to datetime
                if rule_data.get("created_at"):
                    rule_data["created_at"] = datetime.fromisoformat(rule_data["created_at"])
                if rule_data.get("updated_at"):
                    rule_data["updated_at"] = datetime.fromisoformat(rule_data["updated_at"])
                
                # Convert conditions and enums
                conditions = []
                for cond_data in rule_data.get("conditions", []):
                    # Handle enum conversion safely
                    operator_value = cond_data["operator"]
                    if isinstance(operator_value, str):
                        # Try to find the enum by value
                        operator = None
                        for op in RuleOperator:
                            if op.value == operator_value:
                                operator = op
                                break
                        if operator is None:
                            logger.warning(f"Unknown operator: {operator_value}, skipping condition")
                            continue
                    else:
                        operator = RuleOperator(operator_value)
                    
                    condition = PolicyCondition(
                        field=cond_data["field"],
                        operator=operator,
                        value=cond_data["value"],
                        case_sensitive=cond_data.get("case_sensitive", True)
                    )
                    conditions.append(condition)
                
                actions = [PolicyAction(action) for action in rule_data.get("actions", [])]
                threat_level = ThreatLevel(rule_data.get("threat_level", "medium"))
                
                rule = PolicyRule(
                    id=rule_data["id"],
                    name=rule_data["name"],
                    description=rule_data["description"],
                    conditions=conditions,
                    actions=actions,
                    priority=rule_data["priority"],
                    enabled=rule_data.get("enabled", True),
                    threat_level=threat_level,
                    cooldown_seconds=rule_data.get("cooldown_seconds", 0),
                    max_triggers_per_hour=rule_data.get("max_triggers_per_hour", 100),
                    metadata=rule_data.get("metadata", {}),
                    created_at=rule_data.get("created_at"),
                    updated_at=rule_data.get("updated_at")
                )
                
                self._rules[rule.id] = rule
                
            except Exception as e:
                logger.error(f"Error loading rule from {rule_file}: {e}")


# Global instance
policy_engine = PolicyEngine()