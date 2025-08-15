"""
Automated Incident Response Service with Escalation Procedures.

This module implements comprehensive incident response automation with:
- Automated incident detection and classification
- Escalation procedures with time-based triggers
- Response playbooks and automated remediation
- Incident tracking and lifecycle management
- Integration with security alerting and monitoring systems
"""

import asyncio
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import logging
import uuid
import redis.asyncio as redis

from app.config import settings
from app.utils.logging import get_service_logger
from app.services.audit_logger import audit_logger, AuditEventSeverity
from app.services.security_alerting_service import security_alerting_service, AlertSeverity

logger = get_service_logger("incident_response_service")


class IncidentSeverity(Enum):
    """Incident severity levels."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(Enum):
    """Incident status tracking."""
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class IncidentCategory(Enum):
    """Incident categories."""
    AUTHENTICATION_ATTACK = "authentication_attack"
    CREDENTIAL_STUFFING = "credential_stuffing"
    BRUTE_FORCE = "brute_force"
    ACCOUNT_TAKEOVER = "account_takeover"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"
    DATA_BREACH = "data_breach"
    SYSTEM_COMPROMISE = "system_compromise"
    MALWARE_DETECTION = "malware_detection"
    INSIDER_THREAT = "insider_threat"
    POLICY_VIOLATION = "policy_violation"


class ResponseAction(Enum):
    """Automated response actions."""
    BLOCK_IP = "block_ip"
    LOCK_ACCOUNT = "lock_account"
    REVOKE_SESSIONS = "revoke_sessions"
    INCREASE_MONITORING = "increase_monitoring"
    NOTIFY_SECURITY_TEAM = "notify_security_team"
    ESCALATE_TO_SOC = "escalate_to_soc"
    COLLECT_FORENSICS = "collect_forensics"
    QUARANTINE_SYSTEM = "quarantine_system"
    RESET_CREDENTIALS = "reset_credentials"
    ENABLE_MFA = "enable_mfa"


@dataclass
class IncidentPlaybook:
    """Incident response playbook."""
    id: str
    name: str
    description: str
    category: IncidentCategory
    severity_threshold: IncidentSeverity
    automated_actions: List[ResponseAction]
    escalation_rules: List[Dict[str, Any]]
    investigation_steps: List[str]
    containment_steps: List[str]
    recovery_steps: List[str]
    is_active: bool
    created_at: datetime
    updated_at: datetime


@dataclass
class SecurityIncident:
    """Security incident data structure."""
    id: str
    title: str
    description: str
    category: IncidentCategory
    severity: IncidentSeverity
    status: IncidentStatus
    playbook_id: Optional[str]
    source_event_id: Optional[str]
    affected_users: List[str]
    affected_systems: List[str]
    threat_indicators: Dict[str, Any]
    timeline: List[Dict[str, Any]]
    response_actions: List[Dict[str, Any]]
    escalation_history: List[Dict[str, Any]]
    assigned_to: Optional[str]
    created_at: datetime
    updated_at: datetime
    resolved_at: Optional[datetime]
    closed_at: Optional[datetime]
    metadata: Dict[str, Any]


@dataclass
class EscalationRule:
    """Escalation rule configuration."""
    id: str
    name: str
    trigger_conditions: Dict[str, Any]
    escalation_delay_minutes: int
    escalation_actions: List[str]
    notification_recipients: List[str]
    is_active: bool


class IncidentResponseService:
    """
    Automated incident response service with comprehensive escalation procedures.
    
    Provides automated incident detection, classification, response, and escalation
    based on configurable playbooks and rules.
    """
    
    def __init__(self):
        self.redis_client: Optional[redis.Redis] = None
        self.playbooks: Dict[str, IncidentPlaybook] = {}
        self.active_incidents: Dict[str, SecurityIncident] = {}
        self.escalation_rules: Dict[str, EscalationRule] = {}
        self.escalation_queue: asyncio.Queue = asyncio.Queue()
        self.is_initialized = False
        
    async def initialize(self):
        """Initialize the incident response service."""
        try:
            self.redis_client = redis.from_url(
                settings.REDIS_URL,
                encoding="utf-8",
                decode_responses=True
            )
            await self.redis_client.ping()
            
            # Load playbooks and escalation rules
            await self._load_playbooks()
            await self._load_escalation_rules()
            
            # Start escalation worker
            asyncio.create_task(self._escalation_worker())
            
            logger.info("Incident response service initialized successfully")
            self.is_initialized = True
            
        except Exception as e:
            logger.error(f"Failed to initialize incident response service: {e}")
            raise
    
    async def create_incident(
        self,
        title: str,
        description: str,
        category: IncidentCategory,
        severity: IncidentSeverity,
        source_event_id: Optional[str] = None,
        threat_indicators: Optional[Dict[str, Any]] = None,
        affected_users: Optional[List[str]] = None,
        affected_systems: Optional[List[str]] = None,
        created_by: Optional[str] = None
    ) -> str:
        """
        Create new security incident with automated response.
        
        Args:
            title: Incident title
            description: Incident description
            category: Incident category
            severity: Incident severity
            source_event_id: Source security event ID
            threat_indicators: Threat indicators and IOCs
            affected_users: List of affected user IDs
            affected_systems: List of affected systems
            created_by: User who created the incident
            
        Returns:
            Incident ID
        """
        try:
            incident_id = str(uuid.uuid4())
            
            # Find matching playbook
            playbook = await self._find_matching_playbook(category, severity)
            
            # Create incident
            incident = SecurityIncident(
                id=incident_id,
                title=title,
                description=description,
                category=category,
                severity=severity,
                status=IncidentStatus.OPEN,
                playbook_id=playbook.id if playbook else None,
                source_event_id=source_event_id,
                affected_users=affected_users or [],
                affected_systems=affected_systems or [],
                threat_indicators=threat_indicators or {},
                timeline=[{
                    "timestamp": datetime.utcnow().isoformat(),
                    "action": "incident_created",
                    "description": f"Incident created: {title}",
                    "actor": created_by or "system"
                }],
                response_actions=[],
                escalation_history=[],
                assigned_to=None,
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow(),
                resolved_at=None,
                closed_at=None,
                metadata={"created_by": created_by}
            )
            
            # Store incident
            self.active_incidents[incident_id] = incident
            await self._store_incident(incident)
            
            # Execute automated response if playbook exists
            if playbook:
                await self._execute_automated_response(incident, playbook)
            
            # Create security alert
            await security_alerting_service.create_manual_alert(
                title=f"Security Incident Created: {title}",
                description=f"Category: {category.value}\nSeverity: {severity.value}\n\n{description}",
                severity=self._map_incident_to_alert_severity(severity),
                channels=[],  # Will use default channels from alert rules
                recipients=[],  # Will use default recipients from alert rules
                event_data={
                    "incident_id": incident_id,
                    "category": category.value,
                    "severity": severity.value
                },
                created_by=created_by
            )
            
            # Schedule escalation if needed
            await self._schedule_escalation(incident)
            
            # Log incident creation
            await audit_logger.log_security_event(
                event_type="security_incident_created",
                severity=AuditEventSeverity.HIGH,
                user_id=created_by,
                metadata={
                    "incident_id": incident_id,
                    "title": title,
                    "category": category.value,
                    "severity": severity.value,
                    "playbook_id": playbook.id if playbook else None
                }
            )
            
            logger.info(f"Security incident created: {incident_id} - {title}")
            return incident_id
            
        except Exception as e:
            logger.error(f"Error creating security incident: {e}")
            raise
    
    async def update_incident_status(
        self,
        incident_id: str,
        new_status: IncidentStatus,
        updated_by: str,
        notes: Optional[str] = None
    ) -> bool:
        """
        Update incident status with timeline tracking.
        
        Args:
            incident_id: Incident identifier
            new_status: New incident status
            updated_by: User updating the status
            notes: Optional status update notes
            
        Returns:
            True if successfully updated
        """
        try:
            incident = self.active_incidents.get(incident_id)
            if not incident:
                logger.warning(f"Incident {incident_id} not found for status update")
                return False
            
            old_status = incident.status
            incident.status = new_status
            incident.updated_at = datetime.utcnow()
            
            # Add timeline entry
            timeline_entry = {
                "timestamp": datetime.utcnow().isoformat(),
                "action": "status_changed",
                "description": f"Status changed from {old_status.value} to {new_status.value}",
                "actor": updated_by,
                "notes": notes
            }
            incident.timeline.append(timeline_entry)
            
            # Handle status-specific actions
            if new_status == IncidentStatus.RESOLVED:
                incident.resolved_at = datetime.utcnow()
                await self._handle_incident_resolution(incident, updated_by)
            elif new_status == IncidentStatus.CLOSED:
                incident.closed_at = datetime.utcnow()
                await self._handle_incident_closure(incident, updated_by)
            
            # Store updated incident
            await self._store_incident(incident)
            
            # Log status update
            await audit_logger.log_security_event(
                event_type="incident_status_updated",
                severity=AuditEventSeverity.MEDIUM,
                user_id=updated_by,
                metadata={
                    "incident_id": incident_id,
                    "old_status": old_status.value,
                    "new_status": new_status.value,
                    "notes": notes
                }
            )
            
            logger.info(f"Incident {incident_id} status updated to {new_status.value} by {updated_by}")
            return True
            
        except Exception as e:
            logger.error(f"Error updating incident status: {e}")
            return False
    
    async def assign_incident(
        self,
        incident_id: str,
        assigned_to: str,
        assigned_by: str
    ) -> bool:
        """
        Assign incident to security analyst.
        
        Args:
            incident_id: Incident identifier
            assigned_to: User being assigned the incident
            assigned_by: User making the assignment
            
        Returns:
            True if successfully assigned
        """
        try:
            incident = self.active_incidents.get(incident_id)
            if not incident:
                logger.warning(f"Incident {incident_id} not found for assignment")
                return False
            
            old_assignee = incident.assigned_to
            incident.assigned_to = assigned_to
            incident.updated_at = datetime.utcnow()
            
            # Add timeline entry
            timeline_entry = {
                "timestamp": datetime.utcnow().isoformat(),
                "action": "incident_assigned",
                "description": f"Incident assigned to {assigned_to}",
                "actor": assigned_by,
                "previous_assignee": old_assignee
            }
            incident.timeline.append(timeline_entry)
            
            # Update status to investigating if still open
            if incident.status == IncidentStatus.OPEN:
                incident.status = IncidentStatus.INVESTIGATING
                timeline_entry["description"] += " and status changed to investigating"
            
            # Store updated incident
            await self._store_incident(incident)
            
            # Log assignment
            await audit_logger.log_security_event(
                event_type="incident_assigned",
                severity=AuditEventSeverity.MEDIUM,
                user_id=assigned_by,
                metadata={
                    "incident_id": incident_id,
                    "assigned_to": assigned_to,
                    "previous_assignee": old_assignee
                }
            )
            
            logger.info(f"Incident {incident_id} assigned to {assigned_to} by {assigned_by}")
            return True
            
        except Exception as e:
            logger.error(f"Error assigning incident: {e}")
            return False
    
    async def add_incident_note(
        self,
        incident_id: str,
        note: str,
        added_by: str,
        note_type: str = "investigation"
    ) -> bool:
        """
        Add investigation note to incident.
        
        Args:
            incident_id: Incident identifier
            note: Investigation note
            added_by: User adding the note
            note_type: Type of note (investigation, containment, recovery)
            
        Returns:
            True if successfully added
        """
        try:
            incident = self.active_incidents.get(incident_id)
            if not incident:
                logger.warning(f"Incident {incident_id} not found for note addition")
                return False
            
            # Add timeline entry
            timeline_entry = {
                "timestamp": datetime.utcnow().isoformat(),
                "action": f"{note_type}_note_added",
                "description": note,
                "actor": added_by,
                "note_type": note_type
            }
            incident.timeline.append(timeline_entry)
            incident.updated_at = datetime.utcnow()
            
            # Store updated incident
            await self._store_incident(incident)
            
            # Log note addition
            await audit_logger.log_security_event(
                event_type="incident_note_added",
                severity=AuditEventSeverity.LOW,
                user_id=added_by,
                metadata={
                    "incident_id": incident_id,
                    "note_type": note_type,
                    "note_length": len(note)
                }
            )
            
            return True
            
        except Exception as e:
            logger.error(f"Error adding incident note: {e}")
            return False
    
    async def get_active_incidents(
        self,
        severity_filter: Optional[IncidentSeverity] = None,
        status_filter: Optional[IncidentStatus] = None,
        assigned_to: Optional[str] = None,
        limit: int = 100
    ) -> List[SecurityIncident]:
        """
        Get active security incidents with optional filters.
        
        Args:
            severity_filter: Filter by severity level
            status_filter: Filter by incident status
            assigned_to: Filter by assigned user
            limit: Maximum number of incidents to return
            
        Returns:
            List of matching incidents
        """
        try:
            incidents = list(self.active_incidents.values())
            
            # Apply filters
            if severity_filter:
                incidents = [i for i in incidents if i.severity == severity_filter]
            
            if status_filter:
                incidents = [i for i in incidents if i.status == status_filter]
            
            if assigned_to:
                incidents = [i for i in incidents if i.assigned_to == assigned_to]
            
            # Sort by severity and creation time
            severity_order = {
                IncidentSeverity.CRITICAL: 4,
                IncidentSeverity.HIGH: 3,
                IncidentSeverity.MEDIUM: 2,
                IncidentSeverity.LOW: 1
            }
            
            incidents.sort(
                key=lambda i: (severity_order.get(i.severity, 0), i.created_at),
                reverse=True
            )
            
            return incidents[:limit]
            
        except Exception as e:
            logger.error(f"Error getting active incidents: {e}")
            return []
    
    async def get_incident_statistics(
        self,
        time_window_hours: int = 24
    ) -> Dict[str, Any]:
        """
        Get incident statistics for monitoring dashboard.
        
        Args:
            time_window_hours: Time window for statistics
            
        Returns:
            Incident statistics
        """
        try:
            start_time = datetime.utcnow() - timedelta(hours=time_window_hours)
            
            # Filter incidents by time window
            recent_incidents = [
                i for i in self.active_incidents.values()
                if i.created_at >= start_time
            ]
            
            # Calculate statistics
            total_incidents = len(recent_incidents)
            incidents_by_severity = {s.value: 0 for s in IncidentSeverity}
            incidents_by_status = {s.value: 0 for s in IncidentStatus}
            incidents_by_category = {c.value: 0 for c in IncidentCategory}
            
            open_incidents = 0
            resolved_incidents = 0
            avg_resolution_time = 0
            resolution_times = []
            
            for incident in recent_incidents:
                # Severity distribution
                incidents_by_severity[incident.severity.value] += 1
                
                # Status distribution
                incidents_by_status[incident.status.value] += 1
                
                # Category distribution
                incidents_by_category[incident.category.value] += 1
                
                # Resolution metrics
                if incident.status in [IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, IncidentStatus.CONTAINED]:
                    open_incidents += 1
                elif incident.status in [IncidentStatus.RESOLVED, IncidentStatus.CLOSED]:
                    resolved_incidents += 1
                    
                    if incident.resolved_at:
                        resolution_time = (incident.resolved_at - incident.created_at).total_seconds()
                        resolution_times.append(resolution_time)
            
            # Calculate average resolution time
            if resolution_times:
                avg_resolution_time = sum(resolution_times) / len(resolution_times)
            
            return {
                "time_window_hours": time_window_hours,
                "total_incidents": total_incidents,
                "open_incidents": open_incidents,
                "resolved_incidents": resolved_incidents,
                "incidents_by_severity": incidents_by_severity,
                "incidents_by_status": incidents_by_status,
                "incidents_by_category": incidents_by_category,
                "average_resolution_time_seconds": round(avg_resolution_time, 2),
                "active_playbooks": len([p for p in self.playbooks.values() if p.is_active])
            }
            
        except Exception as e:
            logger.error(f"Error getting incident statistics: {e}")
            return {"error": str(e)}
    
    async def _find_matching_playbook(
        self,
        category: IncidentCategory,
        severity: IncidentSeverity
    ) -> Optional[IncidentPlaybook]:
        """Find matching playbook for incident."""
        try:
            # Find playbooks matching category and severity
            matching_playbooks = []
            
            for playbook in self.playbooks.values():
                if not playbook.is_active:
                    continue
                
                if playbook.category == category:
                    # Check if severity meets threshold
                    severity_levels = {
                        IncidentSeverity.LOW: 1,
                        IncidentSeverity.MEDIUM: 2,
                        IncidentSeverity.HIGH: 3,
                        IncidentSeverity.CRITICAL: 4
                    }
                    
                    incident_level = severity_levels.get(severity, 1)
                    threshold_level = severity_levels.get(playbook.severity_threshold, 1)
                    
                    if incident_level >= threshold_level:
                        matching_playbooks.append(playbook)
            
            # Return the most specific playbook (highest severity threshold)
            if matching_playbooks:
                return max(
                    matching_playbooks,
                    key=lambda p: severity_levels.get(p.severity_threshold, 1)
                )
            
            return None
            
        except Exception as e:
            logger.error(f"Error finding matching playbook: {e}")
            return None
    
    async def _execute_automated_response(
        self,
        incident: SecurityIncident,
        playbook: IncidentPlaybook
    ):
        """Execute automated response actions from playbook."""
        try:
            executed_actions = []
            
            for action in playbook.automated_actions:
                try:
                    success = await self._execute_response_action(incident, action)
                    
                    action_result = {
                        "action": action.value,
                        "timestamp": datetime.utcnow().isoformat(),
                        "success": success,
                        "automated": True
                    }
                    
                    incident.response_actions.append(action_result)
                    executed_actions.append(action.value)
                    
                    # Add timeline entry
                    timeline_entry = {
                        "timestamp": datetime.utcnow().isoformat(),
                        "action": "automated_response",
                        "description": f"Executed automated action: {action.value}",
                        "actor": "system",
                        "success": success
                    }
                    incident.timeline.append(timeline_entry)
                    
                except Exception as action_error:
                    logger.error(f"Error executing automated action {action.value}: {action_error}")
                    
                    # Log failed action
                    action_result = {
                        "action": action.value,
                        "timestamp": datetime.utcnow().isoformat(),
                        "success": False,
                        "error": str(action_error),
                        "automated": True
                    }
                    incident.response_actions.append(action_result)
            
            # Update incident
            incident.updated_at = datetime.utcnow()
            await self._store_incident(incident)
            
            logger.info(f"Executed {len(executed_actions)} automated actions for incident {incident.id}")
            
        except Exception as e:
            logger.error(f"Error executing automated response: {e}")
    
    async def _execute_response_action(
        self,
        incident: SecurityIncident,
        action: ResponseAction
    ) -> bool:
        """Execute specific response action."""
        try:
            if action == ResponseAction.BLOCK_IP:
                return await self._block_ip_addresses(incident)
            elif action == ResponseAction.LOCK_ACCOUNT:
                return await self._lock_user_accounts(incident)
            elif action == ResponseAction.REVOKE_SESSIONS:
                return await self._revoke_user_sessions(incident)
            elif action == ResponseAction.INCREASE_MONITORING:
                return await self._increase_monitoring(incident)
            elif action == ResponseAction.NOTIFY_SECURITY_TEAM:
                return await self._notify_security_team(incident)
            elif action == ResponseAction.COLLECT_FORENSICS:
                return await self._collect_forensic_data(incident)
            else:
                logger.warning(f"Unsupported response action: {action.value}")
                return False
                
        except Exception as e:
            logger.error(f"Error executing response action {action.value}: {e}")
            return False
    
    async def _block_ip_addresses(self, incident: SecurityIncident) -> bool:
        """Block IP addresses associated with incident."""
        try:
            # Extract IP addresses from threat indicators
            ip_addresses = []
            
            if "ip_address" in incident.threat_indicators:
                ip_addresses.append(incident.threat_indicators["ip_address"])
            
            if "source_ips" in incident.threat_indicators:
                ip_addresses.extend(incident.threat_indicators["source_ips"])
            
            # This would integrate with firewall/WAF to block IPs
            # For now, we'll just log the action
            for ip in ip_addresses:
                logger.info(f"Blocking IP address {ip} for incident {incident.id}")
                
                # Add to Redis blacklist (example implementation)
                if self.redis_client:
                    await self.redis_client.setex(f"blocked_ip:{ip}", 3600, incident.id)
            
            return len(ip_addresses) > 0
            
        except Exception as e:
            logger.error(f"Error blocking IP addresses: {e}")
            return False
    
    async def _lock_user_accounts(self, incident: SecurityIncident) -> bool:
        """Lock user accounts associated with incident."""
        try:
            locked_count = 0
            
            for user_id in incident.affected_users:
                # This would integrate with user management system
                # For now, we'll just log the action
                logger.info(f"Locking user account {user_id} for incident {incident.id}")
                
                # Add to Redis locked accounts (example implementation)
                if self.redis_client:
                    await self.redis_client.setex(f"locked_account:{user_id}", 7200, incident.id)
                
                locked_count += 1
            
            return locked_count > 0
            
        except Exception as e:
            logger.error(f"Error locking user accounts: {e}")
            return False
    
    async def _revoke_user_sessions(self, incident: SecurityIncident) -> bool:
        """Revoke user sessions associated with incident."""
        try:
            revoked_count = 0
            
            for user_id in incident.affected_users:
                # This would integrate with session management system
                logger.info(f"Revoking sessions for user {user_id} for incident {incident.id}")
                
                # Mark sessions for revocation (example implementation)
                if self.redis_client:
                    await self.redis_client.setex(f"revoke_sessions:{user_id}", 3600, incident.id)
                
                revoked_count += 1
            
            return revoked_count > 0
            
        except Exception as e:
            logger.error(f"Error revoking user sessions: {e}")
            return False
    
    async def _increase_monitoring(self, incident: SecurityIncident) -> bool:
        """Increase monitoring for incident-related entities."""
        try:
            # This would integrate with monitoring systems to increase alerting sensitivity
            logger.info(f"Increasing monitoring for incident {incident.id}")
            
            # Example: Lower threat score thresholds for affected users/IPs
            monitoring_config = {
                "incident_id": incident.id,
                "enhanced_monitoring": True,
                "threshold_reduction": 0.5,
                "duration_hours": 24
            }
            
            if self.redis_client:
                await self.redis_client.setex(
                    f"enhanced_monitoring:{incident.id}",
                    86400,  # 24 hours
                    json.dumps(monitoring_config)
                )
            
            return True
            
        except Exception as e:
            logger.error(f"Error increasing monitoring: {e}")
            return False
    
    async def _notify_security_team(self, incident: SecurityIncident) -> bool:
        """Notify security team about incident."""
        try:
            # This would send notifications to security team
            logger.info(f"Notifying security team about incident {incident.id}")
            
            # Create high-priority alert
            await security_alerting_service.create_manual_alert(
                title=f"Security Incident Requires Attention: {incident.title}",
                description=f"Incident ID: {incident.id}\nSeverity: {incident.severity.value}\nCategory: {incident.category.value}\n\n{incident.description}",
                severity=AlertSeverity.CRITICAL,
                channels=[],  # Use default channels
                recipients=[],  # Use default recipients
                event_data={"incident_id": incident.id},
                created_by="incident_response_system"
            )
            
            return True
            
        except Exception as e:
            logger.error(f"Error notifying security team: {e}")
            return False
    
    async def _collect_forensic_data(self, incident: SecurityIncident) -> bool:
        """Collect forensic data for incident."""
        try:
            # This would trigger forensic data collection
            logger.info(f"Collecting forensic data for incident {incident.id}")
            
            # Example: Preserve logs, network captures, system snapshots
            forensic_tasks = {
                "incident_id": incident.id,
                "tasks": [
                    "preserve_authentication_logs",
                    "capture_network_traffic",
                    "snapshot_affected_systems",
                    "collect_user_activity_logs"
                ],
                "timestamp": datetime.utcnow().isoformat()
            }
            
            if self.redis_client:
                await self.redis_client.setex(
                    f"forensic_collection:{incident.id}",
                    604800,  # 7 days
                    json.dumps(forensic_tasks)
                )
            
            return True
            
        except Exception as e:
            logger.error(f"Error collecting forensic data: {e}")
            return False
    
    async def _schedule_escalation(self, incident: SecurityIncident):
        """Schedule escalation for incident if needed."""
        try:
            # Find applicable escalation rules
            applicable_rules = []
            
            for rule in self.escalation_rules.values():
                if not rule.is_active:
                    continue
                
                # Check if rule applies to this incident
                if await self._evaluate_escalation_conditions(rule, incident):
                    applicable_rules.append(rule)
            
            # Schedule escalation tasks
            for rule in applicable_rules:
                escalation_time = datetime.utcnow() + timedelta(minutes=rule.escalation_delay_minutes)
                
                escalation_task = {
                    "incident_id": incident.id,
                    "rule_id": rule.id,
                    "escalation_time": escalation_time.isoformat(),
                    "actions": rule.escalation_actions,
                    "recipients": rule.notification_recipients
                }
                
                await self.escalation_queue.put(escalation_task)
                
                logger.info(f"Scheduled escalation for incident {incident.id} in {rule.escalation_delay_minutes} minutes")
            
        except Exception as e:
            logger.error(f"Error scheduling escalation: {e}")
    
    async def _evaluate_escalation_conditions(
        self,
        rule: EscalationRule,
        incident: SecurityIncident
    ) -> bool:
        """Evaluate if escalation rule applies to incident."""
        try:
            conditions = rule.trigger_conditions
            
            # Check severity
            if "min_severity" in conditions:
                severity_levels = {
                    IncidentSeverity.LOW: 1,
                    IncidentSeverity.MEDIUM: 2,
                    IncidentSeverity.HIGH: 3,
                    IncidentSeverity.CRITICAL: 4
                }
                
                incident_level = severity_levels.get(incident.severity, 1)
                min_level = severity_levels.get(
                    IncidentSeverity(conditions["min_severity"]), 1
                )
                
                if incident_level < min_level:
                    return False
            
            # Check categories
            if "categories" in conditions:
                if incident.category.value not in conditions["categories"]:
                    return False
            
            # Check if unassigned
            if conditions.get("unassigned_only", False):
                if incident.assigned_to is not None:
                    return False
            
            return True
            
        except Exception as e:
            logger.error(f"Error evaluating escalation conditions: {e}")
            return False
    
    async def _escalation_worker(self):
        """Background worker for incident escalation."""
        while True:
            try:
                # Get escalation task from queue
                escalation_task = await self.escalation_queue.get()
                
                # Check if escalation time has arrived
                escalation_time = datetime.fromisoformat(escalation_task["escalation_time"])
                
                if datetime.utcnow() >= escalation_time:
                    await self._execute_escalation(escalation_task)
                else:
                    # Put back in queue for later
                    await self.escalation_queue.put(escalation_task)
                    await asyncio.sleep(60)  # Check again in 1 minute
                
                # Mark task as done
                self.escalation_queue.task_done()
                
            except Exception as e:
                logger.error(f"Error in escalation worker: {e}")
                await asyncio.sleep(60)  # Wait before retrying
    
    async def _execute_escalation(self, escalation_task: Dict[str, Any]):
        """Execute escalation actions."""
        try:
            incident_id = escalation_task["incident_id"]
            rule_id = escalation_task["rule_id"]
            
            incident = self.active_incidents.get(incident_id)
            if not incident:
                logger.warning(f"Incident {incident_id} not found for escalation")
                return
            
            # Check if incident is still eligible for escalation
            if incident.status in [IncidentStatus.RESOLVED, IncidentStatus.CLOSED]:
                logger.info(f"Incident {incident_id} already resolved, skipping escalation")
                return
            
            # Execute escalation actions
            for action in escalation_task["actions"]:
                if action == "notify_manager":
                    await self._notify_security_manager(incident)
                elif action == "escalate_to_soc":
                    await self._escalate_to_soc(incident)
                elif action == "create_high_priority_alert":
                    await self._create_escalation_alert(incident)
            
            # Record escalation in incident history
            escalation_entry = {
                "timestamp": datetime.utcnow().isoformat(),
                "rule_id": rule_id,
                "actions": escalation_task["actions"],
                "recipients": escalation_task["recipients"]
            }
            incident.escalation_history.append(escalation_entry)
            
            # Add timeline entry
            timeline_entry = {
                "timestamp": datetime.utcnow().isoformat(),
                "action": "incident_escalated",
                "description": f"Incident escalated due to rule {rule_id}",
                "actor": "system"
            }
            incident.timeline.append(timeline_entry)
            
            # Update incident
            incident.updated_at = datetime.utcnow()
            await self._store_incident(incident)
            
            logger.info(f"Executed escalation for incident {incident_id}")
            
        except Exception as e:
            logger.error(f"Error executing escalation: {e}")
    
    async def _notify_security_manager(self, incident: SecurityIncident):
        """Notify security manager about escalated incident."""
        # This would send notifications to security management
        logger.info(f"Notifying security manager about escalated incident {incident.id}")
    
    async def _escalate_to_soc(self, incident: SecurityIncident):
        """Escalate incident to Security Operations Center."""
        # This would integrate with SOC systems
        logger.info(f"Escalating incident {incident.id} to SOC")
    
    async def _create_escalation_alert(self, incident: SecurityIncident):
        """Create high-priority alert for escalated incident."""
        await security_alerting_service.create_manual_alert(
            title=f"ESCALATED: {incident.title}",
            description=f"Incident {incident.id} has been escalated due to lack of response.\n\n{incident.description}",
            severity=AlertSeverity.EMERGENCY,
            channels=[],
            recipients=[],
            event_data={"incident_id": incident.id, "escalated": True},
            created_by="escalation_system"
        )
    
    def _map_incident_to_alert_severity(self, incident_severity: IncidentSeverity) -> AlertSeverity:
        """Map incident severity to alert severity."""
        mapping = {
            IncidentSeverity.LOW: AlertSeverity.INFO,
            IncidentSeverity.MEDIUM: AlertSeverity.WARNING,
            IncidentSeverity.HIGH: AlertSeverity.CRITICAL,
            IncidentSeverity.CRITICAL: AlertSeverity.EMERGENCY
        }
        return mapping.get(incident_severity, AlertSeverity.WARNING)
    
    async def _handle_incident_resolution(self, incident: SecurityIncident, resolved_by: str):
        """Handle incident resolution actions."""
        try:
            # Remove from active incidents if closed
            if incident.status == IncidentStatus.CLOSED:
                if incident.id in self.active_incidents:
                    del self.active_incidents[incident.id]
            
            logger.info(f"Incident {incident.id} resolved by {resolved_by}")
            
        except Exception as e:
            logger.error(f"Error handling incident resolution: {e}")
    
    async def _handle_incident_closure(self, incident: SecurityIncident, closed_by: str):
        """Handle incident closure actions."""
        try:
            # Remove from active incidents
            if incident.id in self.active_incidents:
                del self.active_incidents[incident.id]
            
            logger.info(f"Incident {incident.id} closed by {closed_by}")
            
        except Exception as e:
            logger.error(f"Error handling incident closure: {e}")
    
    async def _store_incident(self, incident: SecurityIncident):
        """Store incident in persistent storage."""
        try:
            if self.redis_client:
                incident_data = asdict(incident)
                incident_data["created_at"] = incident.created_at.isoformat()
                incident_data["updated_at"] = incident.updated_at.isoformat()
                incident_data["resolved_at"] = incident.resolved_at.isoformat() if incident.resolved_at else None
                incident_data["closed_at"] = incident.closed_at.isoformat() if incident.closed_at else None
                incident_data["category"] = incident.category.value
                incident_data["severity"] = incident.severity.value
                incident_data["status"] = incident.status.value
                
                await self.redis_client.setex(
                    f"security_incident:{incident.id}",
                    86400 * 30,  # 30 days
                    json.dumps(incident_data)
                )
                
        except Exception as e:
            logger.error(f"Error storing incident {incident.id}: {e}")
    
    async def _load_playbooks(self):
        """Load incident response playbooks."""
        try:
            # Default playbooks
            default_playbooks = [
                {
                    "id": "authentication_attack_playbook",
                    "name": "Authentication Attack Response",
                    "description": "Response playbook for authentication-based attacks",
                    "category": "authentication_attack",
                    "severity_threshold": "medium",
                    "automated_actions": ["block_ip", "increase_monitoring", "notify_security_team"],
                    "escalation_rules": [],
                    "investigation_steps": [
                        "Analyze attack patterns and source IPs",
                        "Review affected user accounts",
                        "Check for successful compromises"
                    ],
                    "containment_steps": [
                        "Block malicious IP addresses",
                        "Lock compromised accounts",
                        "Revoke active sessions"
                    ],
                    "recovery_steps": [
                        "Reset compromised credentials",
                        "Enable additional security measures",
                        "Monitor for continued activity"
                    ],
                    "is_active": True
                },
                {
                    "id": "credential_stuffing_playbook",
                    "name": "Credential Stuffing Response",
                    "description": "Response playbook for credential stuffing attacks",
                    "category": "credential_stuffing",
                    "severity_threshold": "high",
                    "automated_actions": ["block_ip", "lock_account", "collect_forensics"],
                    "escalation_rules": [],
                    "investigation_steps": [
                        "Identify attack patterns and volume",
                        "Analyze credential sources",
                        "Assess impact on user accounts"
                    ],
                    "containment_steps": [
                        "Implement rate limiting",
                        "Block attack sources",
                        "Protect targeted accounts"
                    ],
                    "recovery_steps": [
                        "Force password resets for affected users",
                        "Implement additional authentication factors",
                        "Update security policies"
                    ],
                    "is_active": True
                }
            ]
            
            # Convert to IncidentPlaybook objects
            for playbook_data in default_playbooks:
                playbook = IncidentPlaybook(
                    id=playbook_data["id"],
                    name=playbook_data["name"],
                    description=playbook_data["description"],
                    category=IncidentCategory(playbook_data["category"]),
                    severity_threshold=IncidentSeverity(playbook_data["severity_threshold"]),
                    automated_actions=[ResponseAction(a) for a in playbook_data["automated_actions"]],
                    escalation_rules=playbook_data["escalation_rules"],
                    investigation_steps=playbook_data["investigation_steps"],
                    containment_steps=playbook_data["containment_steps"],
                    recovery_steps=playbook_data["recovery_steps"],
                    is_active=playbook_data["is_active"],
                    created_at=datetime.utcnow(),
                    updated_at=datetime.utcnow()
                )
                
                self.playbooks[playbook.id] = playbook
            
            logger.info(f"Loaded {len(self.playbooks)} incident response playbooks")
            
        except Exception as e:
            logger.error(f"Error loading playbooks: {e}")
    
    async def _load_escalation_rules(self):
        """Load escalation rules."""
        try:
            # Default escalation rules
            default_rules = [
                {
                    "id": "unassigned_critical_escalation",
                    "name": "Unassigned Critical Incident Escalation",
                    "trigger_conditions": {
                        "min_severity": "critical",
                        "unassigned_only": True
                    },
                    "escalation_delay_minutes": 15,
                    "escalation_actions": ["notify_manager", "create_high_priority_alert"],
                    "notification_recipients": ["security-manager@company.com"],
                    "is_active": True
                },
                {
                    "id": "long_running_incident_escalation",
                    "name": "Long Running Incident Escalation",
                    "trigger_conditions": {
                        "min_severity": "high"
                    },
                    "escalation_delay_minutes": 60,
                    "escalation_actions": ["escalate_to_soc"],
                    "notification_recipients": ["soc@company.com"],
                    "is_active": True
                }
            ]
            
            # Convert to EscalationRule objects
            for rule_data in default_rules:
                rule = EscalationRule(
                    id=rule_data["id"],
                    name=rule_data["name"],
                    trigger_conditions=rule_data["trigger_conditions"],
                    escalation_delay_minutes=rule_data["escalation_delay_minutes"],
                    escalation_actions=rule_data["escalation_actions"],
                    notification_recipients=rule_data["notification_recipients"],
                    is_active=rule_data["is_active"]
                )
                
                self.escalation_rules[rule.id] = rule
            
            logger.info(f"Loaded {len(self.escalation_rules)} escalation rules")
            
        except Exception as e:
            logger.error(f"Error loading escalation rules: {e}")


# Global instance for use across the application
incident_response_service = IncidentResponseService()