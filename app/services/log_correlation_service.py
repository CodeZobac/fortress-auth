"""
Log Correlation and Analysis Service for Security Event Detection.

This module implements advanced log correlation and analysis capabilities for detecting
security events, attack patterns, and anomalous behavior across the authentication system.
"""

import asyncio
import json
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import logging
from pathlib import Path

from app.config import settings
from app.utils.logging import get_service_logger
from app.services.audit_logger import audit_logger, AuditEventSeverity

logger = get_service_logger("log_correlation")


class CorrelationRuleType(Enum):
    """Types of correlation rules."""
    BRUTE_FORCE = "brute_force"
    CREDENTIAL_STUFFING = "credential_stuffing"
    ACCOUNT_ENUMERATION = "account_enumeration"
    SUSPICIOUS_LOCATION = "suspicious_location"
    RAPID_SUCCESSION = "rapid_succession"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DATA_EXFILTRATION = "data_exfiltration"
    SESSION_ANOMALY = "session_anomaly"


@dataclass
class CorrelationRule:
    """Correlation rule definition."""
    rule_id: str
    rule_type: CorrelationRuleType
    name: str
    description: str
    event_types: List[str]
    time_window_minutes: int
    threshold_count: int
    severity: AuditEventSeverity
    conditions: Dict[str, Any]
    response_actions: List[str]
    is_active: bool = True


@dataclass
class SecurityIncident:
    """Security incident detected through correlation."""
    incident_id: str
    rule_id: str
    rule_type: CorrelationRuleType
    severity: AuditEventSeverity
    title: str
    description: str
    affected_entities: List[str]  # user_ids, ip_addresses, etc.
    event_count: int
    first_event_time: datetime
    last_event_time: datetime
    related_events: List[str]  # event IDs
    threat_indicators: Dict[str, Any]
    recommended_actions: List[str]
    status: str = "open"
    created_at: datetime = None
    
    def __post_init__(self):
        if self.created_at is None:
            self.created_at = datetime.utcnow()


@dataclass
class CorrelationMetrics:
    """Metrics for correlation analysis."""
    total_events_processed: int
    incidents_detected: int
    rules_triggered: int
    false_positives: int
    processing_time_ms: float
    analysis_window_start: datetime
    analysis_window_end: datetime


class LogCorrelationService:
    """
    Advanced log correlation and analysis service for security event detection.
    
    Implements real-time correlation of audit events to detect security incidents,
    attack patterns, and anomalous behavior.
    """
    
    def __init__(self):
        self.correlation_rules = self._initialize_correlation_rules()
        self.event_buffer = deque(maxlen=10000)  # Keep recent events in memory
        self.incident_cache = {}  # Cache for ongoing incidents
        self.metrics = CorrelationMetrics(
            total_events_processed=0,
            incidents_detected=0,
            rules_triggered=0,
            false_positives=0,
            processing_time_ms=0.0,
            analysis_window_start=datetime.utcnow(),
            analysis_window_end=datetime.utcnow()
        )
        
    def _initialize_correlation_rules(self) -> Dict[str, CorrelationRule]:
        """Initialize predefined correlation rules."""
        rules = {}
        
        # Brute Force Attack Detection
        rules["brute_force_login"] = CorrelationRule(
            rule_id="brute_force_login",
            rule_type=CorrelationRuleType.BRUTE_FORCE,
            name="Brute Force Login Attack",
            description="Multiple failed login attempts from same IP or against same user",
            event_types=["login_failed", "authentication_failed"],
            time_window_minutes=15,
            threshold_count=5,
            severity=AuditEventSeverity.HIGH,
            conditions={
                "same_ip": True,
                "different_users": True,
                "min_unique_users": 3
            },
            response_actions=["block_ip", "alert_security_team", "increase_monitoring"]
        )
        
        # Credential Stuffing Detection
        rules["credential_stuffing"] = CorrelationRule(
            rule_id="credential_stuffing",
            rule_type=CorrelationRuleType.CREDENTIAL_STUFFING,
            name="Credential Stuffing Attack",
            description="Rapid login attempts with different credentials from same source",
            event_types=["login_failed", "login_success"],
            time_window_minutes=10,
            threshold_count=20,
            severity=AuditEventSeverity.CRITICAL,
            conditions={
                "same_ip": True,
                "different_credentials": True,
                "rapid_succession": True,
                "max_interval_seconds": 30
            },
            response_actions=["block_ip", "alert_security_team", "trigger_captcha"]
        )
        
        # Account Enumeration Detection
        rules["account_enumeration"] = CorrelationRule(
            rule_id="account_enumeration",
            rule_type=CorrelationRuleType.ACCOUNT_ENUMERATION,
            name="Account Enumeration Attack",
            description="Systematic probing of user accounts",
            event_types=["password_reset_request", "login_failed"],
            time_window_minutes=30,
            threshold_count=10,
            severity=AuditEventSeverity.MEDIUM,
            conditions={
                "same_ip": True,
                "sequential_usernames": True,
                "pattern_matching": True
            },
            response_actions=["rate_limit_ip", "alert_security_team"]
        )
        
        # Suspicious Location Detection
        rules["suspicious_location"] = CorrelationRule(
            rule_id="suspicious_location",
            rule_type=CorrelationRuleType.SUSPICIOUS_LOCATION,
            name="Suspicious Location Access",
            description="Login from unusual geographic location",
            event_types=["login_success"],
            time_window_minutes=60,
            threshold_count=1,
            severity=AuditEventSeverity.MEDIUM,
            conditions={
                "location_change": True,
                "min_distance_km": 1000,
                "max_travel_time_hours": 2
            },
            response_actions=["require_mfa", "alert_user", "monitor_session"]
        )
        
        # Rapid Succession Events
        rules["rapid_succession"] = CorrelationRule(
            rule_id="rapid_succession",
            rule_type=CorrelationRuleType.RAPID_SUCCESSION,
            name="Rapid Succession Events",
            description="Unusually rapid sequence of authentication events",
            event_types=["login_success", "logout", "password_change"],
            time_window_minutes=5,
            threshold_count=10,
            severity=AuditEventSeverity.HIGH,
            conditions={
                "same_user": True,
                "max_interval_seconds": 10,
                "automated_behavior": True
            },
            response_actions=["temporary_lockout", "alert_security_team"]
        )
        
        # Session Anomaly Detection
        rules["session_anomaly"] = CorrelationRule(
            rule_id="session_anomaly",
            rule_type=CorrelationRuleType.SESSION_ANOMALY,
            name="Session Anomaly Detection",
            description="Anomalous session behavior patterns",
            event_types=["session_created", "session_accessed", "session_terminated"],
            time_window_minutes=120,
            threshold_count=3,
            severity=AuditEventSeverity.MEDIUM,
            conditions={
                "concurrent_sessions": True,
                "different_locations": True,
                "device_mismatch": True
            },
            response_actions=["terminate_sessions", "require_reauth", "alert_user"]
        )
        
        return rules
    
    async def analyze_event(self, event_data: Dict[str, Any]) -> List[SecurityIncident]:
        """
        Analyze a single audit event for correlation patterns.
        
        Args:
            event_data: Audit event data
            
        Returns:
            List of detected security incidents
        """
        start_time = datetime.utcnow()
        incidents = []
        
        try:
            # Add event to buffer
            self.event_buffer.append(event_data)
            self.metrics.total_events_processed += 1
            
            # Check each correlation rule
            for rule in self.correlation_rules.values():
                if not rule.is_active:
                    continue
                
                if event_data.get("event_type") in rule.event_types:
                    incident = await self._check_correlation_rule(event_data, rule)
                    if incident:
                        incidents.append(incident)
                        self.metrics.incidents_detected += 1
                        self.metrics.rules_triggered += 1
                        
                        # Log incident detection
                        await audit_logger.log_security_event(
                            event_type="security_incident_detected",
                            severity=incident.severity,
                            user_id=event_data.get("user_id"),
                            ip_address=event_data.get("ip_address"),
                            threat_indicators={
                                "incident_id": incident.incident_id,
                                "rule_type": incident.rule_type.value,
                                "affected_entities": incident.affected_entities,
                                "event_count": incident.event_count
                            },
                            response_action="incident_created",
                            metadata={
                                "rule_id": rule.rule_id,
                                "rule_name": rule.name,
                                "recommended_actions": incident.recommended_actions
                            }
                        )
            
            # Update metrics
            processing_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            self.metrics.processing_time_ms += processing_time
            self.metrics.analysis_window_end = datetime.utcnow()
            
            return incidents
            
        except Exception as e:
            logger.error(f"Error analyzing event for correlation: {e}")
            return []
    
    async def _check_correlation_rule(
        self,
        event_data: Dict[str, Any],
        rule: CorrelationRule
    ) -> Optional[SecurityIncident]:
        """Check if an event triggers a correlation rule."""
        try:
            # Get relevant events within time window
            time_window_start = datetime.utcnow() - timedelta(minutes=rule.time_window_minutes)
            relevant_events = [
                event for event in self.event_buffer
                if (
                    event.get("event_type") in rule.event_types and
                    datetime.fromisoformat(event.get("timestamp", "")) >= time_window_start
                )
            ]
            
            if len(relevant_events) < rule.threshold_count:
                return None
            
            # Apply rule-specific conditions
            if rule.rule_type == CorrelationRuleType.BRUTE_FORCE:
                return await self._check_brute_force_rule(event_data, rule, relevant_events)
            elif rule.rule_type == CorrelationRuleType.CREDENTIAL_STUFFING:
                return await self._check_credential_stuffing_rule(event_data, rule, relevant_events)
            elif rule.rule_type == CorrelationRuleType.ACCOUNT_ENUMERATION:
                return await self._check_account_enumeration_rule(event_data, rule, relevant_events)
            elif rule.rule_type == CorrelationRuleType.SUSPICIOUS_LOCATION:
                return await self._check_suspicious_location_rule(event_data, rule, relevant_events)
            elif rule.rule_type == CorrelationRuleType.RAPID_SUCCESSION:
                return await self._check_rapid_succession_rule(event_data, rule, relevant_events)
            elif rule.rule_type == CorrelationRuleType.SESSION_ANOMALY:
                return await self._check_session_anomaly_rule(event_data, rule, relevant_events)
            
            return None
            
        except Exception as e:
            logger.error(f"Error checking correlation rule {rule.rule_id}: {e}")
            return None
    
    async def _check_brute_force_rule(
        self,
        event_data: Dict[str, Any],
        rule: CorrelationRule,
        events: List[Dict[str, Any]]
    ) -> Optional[SecurityIncident]:
        """Check brute force attack pattern."""
        ip_address = event_data.get("ip_address")
        if not ip_address:
            return None
        
        # Group events by IP address
        ip_events = [e for e in events if e.get("ip_address") == ip_address]
        
        if len(ip_events) >= rule.threshold_count:
            # Check for different users being targeted
            unique_users = set(e.get("user_id") for e in ip_events if e.get("user_id"))
            
            if len(unique_users) >= rule.conditions.get("min_unique_users", 3):
                return SecurityIncident(
                    incident_id=f"brute_force_{ip_address}_{int(datetime.utcnow().timestamp())}",
                    rule_id=rule.rule_id,
                    rule_type=rule.rule_type,
                    severity=rule.severity,
                    title=f"Brute Force Attack from {ip_address}",
                    description=f"Detected {len(ip_events)} failed login attempts from {ip_address} targeting {len(unique_users)} different users",
                    affected_entities=[ip_address] + list(unique_users),
                    event_count=len(ip_events),
                    first_event_time=datetime.fromisoformat(min(e.get("timestamp") for e in ip_events)),
                    last_event_time=datetime.fromisoformat(max(e.get("timestamp") for e in ip_events)),
                    related_events=[e.get("id") for e in ip_events if e.get("id")],
                    threat_indicators={
                        "attack_type": "brute_force",
                        "source_ip": ip_address,
                        "targeted_users": list(unique_users),
                        "failure_rate": len([e for e in ip_events if not e.get("success", True)]) / len(ip_events)
                    },
                    recommended_actions=rule.response_actions
                )
        
        return None
    
    async def _check_credential_stuffing_rule(
        self,
        event_data: Dict[str, Any],
        rule: CorrelationRule,
        events: List[Dict[str, Any]]
    ) -> Optional[SecurityIncident]:
        """Check credential stuffing attack pattern."""
        ip_address = event_data.get("ip_address")
        if not ip_address:
            return None
        
        # Group events by IP address
        ip_events = [e for e in events if e.get("ip_address") == ip_address]
        
        if len(ip_events) >= rule.threshold_count:
            # Check for rapid succession
            timestamps = [datetime.fromisoformat(e.get("timestamp")) for e in ip_events]
            timestamps.sort()
            
            rapid_succession = True
            max_interval = rule.conditions.get("max_interval_seconds", 30)
            
            for i in range(1, len(timestamps)):
                interval = (timestamps[i] - timestamps[i-1]).total_seconds()
                if interval > max_interval:
                    rapid_succession = False
                    break
            
            if rapid_succession:
                unique_users = set(e.get("user_id") for e in ip_events if e.get("user_id"))
                
                return SecurityIncident(
                    incident_id=f"credential_stuffing_{ip_address}_{int(datetime.utcnow().timestamp())}",
                    rule_id=rule.rule_id,
                    rule_type=rule.rule_type,
                    severity=rule.severity,
                    title=f"Credential Stuffing Attack from {ip_address}",
                    description=f"Detected {len(ip_events)} rapid login attempts from {ip_address} with different credentials",
                    affected_entities=[ip_address] + list(unique_users),
                    event_count=len(ip_events),
                    first_event_time=timestamps[0],
                    last_event_time=timestamps[-1],
                    related_events=[e.get("id") for e in ip_events if e.get("id")],
                    threat_indicators={
                        "attack_type": "credential_stuffing",
                        "source_ip": ip_address,
                        "attempt_rate": len(ip_events) / ((timestamps[-1] - timestamps[0]).total_seconds() / 60),
                        "unique_credentials": len(unique_users)
                    },
                    recommended_actions=rule.response_actions
                )
        
        return None
    
    async def _check_account_enumeration_rule(
        self,
        event_data: Dict[str, Any],
        rule: CorrelationRule,
        events: List[Dict[str, Any]]
    ) -> Optional[SecurityIncident]:
        """Check account enumeration attack pattern."""
        ip_address = event_data.get("ip_address")
        if not ip_address:
            return None
        
        # Group events by IP address
        ip_events = [e for e in events if e.get("ip_address") == ip_address]
        
        if len(ip_events) >= rule.threshold_count:
            # Check for sequential username patterns
            usernames = [e.get("metadata", {}).get("email", "") for e in ip_events]
            usernames = [u for u in usernames if u]
            
            # Simple pattern detection (could be enhanced with ML)
            sequential_pattern = self._detect_sequential_pattern(usernames)
            
            if sequential_pattern:
                return SecurityIncident(
                    incident_id=f"account_enum_{ip_address}_{int(datetime.utcnow().timestamp())}",
                    rule_id=rule.rule_id,
                    rule_type=rule.rule_type,
                    severity=rule.severity,
                    title=f"Account Enumeration from {ip_address}",
                    description=f"Detected systematic account probing from {ip_address} with {len(usernames)} different usernames",
                    affected_entities=[ip_address] + usernames,
                    event_count=len(ip_events),
                    first_event_time=datetime.fromisoformat(min(e.get("timestamp") for e in ip_events)),
                    last_event_time=datetime.fromisoformat(max(e.get("timestamp") for e in ip_events)),
                    related_events=[e.get("id") for e in ip_events if e.get("id")],
                    threat_indicators={
                        "attack_type": "account_enumeration",
                        "source_ip": ip_address,
                        "pattern_type": sequential_pattern,
                        "probed_accounts": len(usernames)
                    },
                    recommended_actions=rule.response_actions
                )
        
        return None
    
    async def _check_suspicious_location_rule(
        self,
        event_data: Dict[str, Any],
        rule: CorrelationRule,
        events: List[Dict[str, Any]]
    ) -> Optional[SecurityIncident]:
        """Check suspicious location access pattern."""
        user_id = event_data.get("user_id")
        current_location = event_data.get("ip_geolocation", {})
        
        if not user_id or not current_location:
            return None
        
        # Get recent successful logins for this user
        user_events = [
            e for e in events 
            if e.get("user_id") == user_id and e.get("success", False)
        ]
        
        if len(user_events) >= 2:
            # Check for significant location changes
            for prev_event in user_events[:-1]:  # Exclude current event
                prev_location = prev_event.get("ip_geolocation", {})
                if prev_location:
                    distance = self._calculate_distance(current_location, prev_location)
                    time_diff = (
                        datetime.fromisoformat(event_data.get("timestamp")) -
                        datetime.fromisoformat(prev_event.get("timestamp"))
                    ).total_seconds() / 3600  # hours
                    
                    min_distance = rule.conditions.get("min_distance_km", 1000)
                    max_travel_time = rule.conditions.get("max_travel_time_hours", 2)
                    
                    if distance > min_distance and time_diff < max_travel_time:
                        return SecurityIncident(
                            incident_id=f"suspicious_location_{user_id}_{int(datetime.utcnow().timestamp())}",
                            rule_id=rule.rule_id,
                            rule_type=rule.rule_type,
                            severity=rule.severity,
                            title=f"Suspicious Location Access for User {user_id}",
                            description=f"User logged in from {distance:.0f}km away within {time_diff:.1f} hours",
                            affected_entities=[user_id],
                            event_count=2,
                            first_event_time=datetime.fromisoformat(prev_event.get("timestamp")),
                            last_event_time=datetime.fromisoformat(event_data.get("timestamp")),
                            related_events=[prev_event.get("id"), event_data.get("id")],
                            threat_indicators={
                                "attack_type": "impossible_travel",
                                "user_id": user_id,
                                "distance_km": distance,
                                "time_hours": time_diff,
                                "locations": [prev_location, current_location]
                            },
                            recommended_actions=rule.response_actions
                        )
        
        return None
    
    async def _check_rapid_succession_rule(
        self,
        event_data: Dict[str, Any],
        rule: CorrelationRule,
        events: List[Dict[str, Any]]
    ) -> Optional[SecurityIncident]:
        """Check rapid succession events pattern."""
        user_id = event_data.get("user_id")
        if not user_id:
            return None
        
        # Group events by user
        user_events = [e for e in events if e.get("user_id") == user_id]
        
        if len(user_events) >= rule.threshold_count:
            # Check for rapid succession
            timestamps = [datetime.fromisoformat(e.get("timestamp")) for e in user_events]
            timestamps.sort()
            
            max_interval = rule.conditions.get("max_interval_seconds", 10)
            rapid_succession = True
            
            for i in range(1, len(timestamps)):
                interval = (timestamps[i] - timestamps[i-1]).total_seconds()
                if interval > max_interval:
                    rapid_succession = False
                    break
            
            if rapid_succession:
                return SecurityIncident(
                    incident_id=f"rapid_succession_{user_id}_{int(datetime.utcnow().timestamp())}",
                    rule_id=rule.rule_id,
                    rule_type=rule.rule_type,
                    severity=rule.severity,
                    title=f"Rapid Succession Events for User {user_id}",
                    description=f"Detected {len(user_events)} rapid authentication events for user {user_id}",
                    affected_entities=[user_id],
                    event_count=len(user_events),
                    first_event_time=timestamps[0],
                    last_event_time=timestamps[-1],
                    related_events=[e.get("id") for e in user_events if e.get("id")],
                    threat_indicators={
                        "attack_type": "automated_behavior",
                        "user_id": user_id,
                        "event_rate": len(user_events) / ((timestamps[-1] - timestamps[0]).total_seconds() / 60),
                        "event_types": list(set(e.get("event_type") for e in user_events))
                    },
                    recommended_actions=rule.response_actions
                )
        
        return None
    
    async def _check_session_anomaly_rule(
        self,
        event_data: Dict[str, Any],
        rule: CorrelationRule,
        events: List[Dict[str, Any]]
    ) -> Optional[SecurityIncident]:
        """Check session anomaly patterns."""
        user_id = event_data.get("user_id")
        if not user_id:
            return None
        
        # Group session events by user
        session_events = [
            e for e in events 
            if e.get("user_id") == user_id and "session" in e.get("event_type", "")
        ]
        
        if len(session_events) >= rule.threshold_count:
            # Check for concurrent sessions from different locations
            active_sessions = {}
            different_locations = False
            
            for event in session_events:
                session_id = event.get("session_id")
                location = event.get("ip_geolocation", {})
                
                if session_id and location:
                    if session_id in active_sessions:
                        prev_location = active_sessions[session_id]
                        if self._calculate_distance(location, prev_location) > 100:  # 100km threshold
                            different_locations = True
                    else:
                        active_sessions[session_id] = location
            
            if different_locations and len(active_sessions) > 1:
                return SecurityIncident(
                    incident_id=f"session_anomaly_{user_id}_{int(datetime.utcnow().timestamp())}",
                    rule_id=rule.rule_id,
                    rule_type=rule.rule_type,
                    severity=rule.severity,
                    title=f"Session Anomaly for User {user_id}",
                    description=f"Detected concurrent sessions from different locations for user {user_id}",
                    affected_entities=[user_id],
                    event_count=len(session_events),
                    first_event_time=datetime.fromisoformat(min(e.get("timestamp") for e in session_events)),
                    last_event_time=datetime.fromisoformat(max(e.get("timestamp") for e in session_events)),
                    related_events=[e.get("id") for e in session_events if e.get("id")],
                    threat_indicators={
                        "attack_type": "session_hijacking",
                        "user_id": user_id,
                        "concurrent_sessions": len(active_sessions),
                        "locations": list(active_sessions.values())
                    },
                    recommended_actions=rule.response_actions
                )
        
        return None
    
    def _detect_sequential_pattern(self, usernames: List[str]) -> Optional[str]:
        """Detect sequential patterns in usernames."""
        if len(usernames) < 3:
            return None
        
        # Check for numeric sequences
        numeric_pattern = re.compile(r'(\d+)')
        numbers = []
        
        for username in usernames:
            match = numeric_pattern.search(username)
            if match:
                numbers.append(int(match.group(1)))
        
        if len(numbers) >= 3:
            # Check if numbers are sequential
            numbers.sort()
            sequential = all(numbers[i] == numbers[i-1] + 1 for i in range(1, len(numbers)))
            if sequential:
                return "numeric_sequential"
        
        # Check for alphabetic patterns
        if len(set(username[0] for username in usernames if username)) > len(usernames) * 0.8:
            return "alphabetic_enumeration"
        
        return None
    
    def _calculate_distance(self, loc1: Dict[str, Any], loc2: Dict[str, Any]) -> float:
        """Calculate distance between two geographic locations in kilometers."""
        try:
            import math
            
            lat1 = float(loc1.get("latitude", 0))
            lon1 = float(loc1.get("longitude", 0))
            lat2 = float(loc2.get("latitude", 0))
            lon2 = float(loc2.get("longitude", 0))
            
            # Haversine formula
            R = 6371  # Earth's radius in kilometers
            
            dlat = math.radians(lat2 - lat1)
            dlon = math.radians(lon2 - lon1)
            
            a = (math.sin(dlat/2) * math.sin(dlat/2) +
                 math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) *
                 math.sin(dlon/2) * math.sin(dlon/2))
            
            c = 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))
            distance = R * c
            
            return distance
            
        except (ValueError, TypeError):
            return 0.0
    
    async def get_correlation_metrics(self) -> CorrelationMetrics:
        """Get current correlation analysis metrics."""
        return self.metrics
    
    async def get_active_incidents(self) -> List[SecurityIncident]:
        """Get list of active security incidents."""
        return [incident for incident in self.incident_cache.values() if incident.status == "open"]
    
    async def update_incident_status(self, incident_id: str, status: str, notes: str = "") -> bool:
        """Update the status of a security incident."""
        try:
            if incident_id in self.incident_cache:
                self.incident_cache[incident_id].status = status
                
                # Log status update
                await audit_logger.log_security_event(
                    event_type="incident_status_updated",
                    severity=AuditEventSeverity.MEDIUM,
                    metadata={
                        "incident_id": incident_id,
                        "new_status": status,
                        "notes": notes
                    }
                )
                
                return True
            
            return False
            
        except Exception as e:
            logger.error(f"Error updating incident status: {e}")
            return False


# Global instance for use across the application
log_correlation_service = LogCorrelationService()