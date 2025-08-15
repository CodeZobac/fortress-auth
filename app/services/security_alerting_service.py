"""
Automated Security Alerting Service with Multiple Channel Support.

This module implements comprehensive security alerting with:
- Multi-channel alert delivery (email, SMS, webhook, Slack)
- Intelligent alert prioritization and escalation
- Alert correlation and deduplication
- Customizable alert rules and thresholds
- Alert acknowledgment and resolution tracking
"""

import asyncio
import json
import smtplib
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import logging
import uuid
import hashlib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import httpx
import redis.asyncio as redis

from app.config import settings
from app.utils.logging import get_service_logger
from app.services.audit_logger import audit_logger, AuditEventSeverity
from app.services.template_manager import TemplateManager

logger = get_service_logger("security_alerting_service")


class AlertChannel(Enum):
    """Alert delivery channels."""
    EMAIL = "email"
    SMS = "sms"
    WEBHOOK = "webhook"
    SLACK = "slack"
    TEAMS = "teams"
    PAGERDUTY = "pagerduty"


class AlertSeverity(Enum):
    """Alert severity levels."""
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"
    EMERGENCY = "emergency"


class AlertStatus(Enum):
    """Alert status tracking."""
    PENDING = "pending"
    SENT = "sent"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    FAILED = "failed"


@dataclass
class AlertRule:
    """Alert rule configuration."""
    id: str
    name: str
    description: str
    conditions: Dict[str, Any]
    severity: AlertSeverity
    channels: List[AlertChannel]
    recipients: List[str]
    cooldown_minutes: int
    escalation_rules: List[Dict[str, Any]]
    is_active: bool
    created_at: datetime
    updated_at: datetime


@dataclass
class SecurityAlert:
    """Security alert data structure."""
    id: str
    rule_id: str
    title: str
    description: str
    severity: AlertSeverity
    status: AlertStatus
    channels: List[AlertChannel]
    recipients: List[str]
    event_data: Dict[str, Any]
    correlation_id: Optional[str]
    created_at: datetime
    sent_at: Optional[datetime]
    acknowledged_at: Optional[datetime]
    acknowledged_by: Optional[str]
    resolved_at: Optional[datetime]
    resolved_by: Optional[str]
    delivery_attempts: int
    delivery_failures: List[Dict[str, Any]]
    metadata: Dict[str, Any]


@dataclass
class AlertDeliveryResult:
    """Alert delivery result."""
    alert_id: str
    channel: AlertChannel
    recipient: str
    success: bool
    delivery_time: datetime
    error_message: Optional[str]
    response_data: Optional[Dict[str, Any]]


class SecurityAlertingService:
    """
    Comprehensive security alerting service with multi-channel support.
    
    Provides intelligent alert management, delivery, escalation, and tracking
    for security events and incidents.
    """
    
    def __init__(self):
        self.redis_client: Optional[redis.Redis] = None
        self.template_manager = TemplateManager()
        self.alert_rules: Dict[str, AlertRule] = {}
        self.active_alerts: Dict[str, SecurityAlert] = {}
        self.alert_cooldowns: Dict[str, datetime] = {}
        self.correlation_cache: Dict[str, Set[str]] = {}
        self.delivery_queue: asyncio.Queue = asyncio.Queue()
        self.is_initialized = False
        
    async def initialize(self):
        """Initialize the security alerting service."""
        try:
            self.redis_client = redis.from_url(
                settings.REDIS_URL,
                encoding="utf-8",
                decode_responses=True
            )
            await self.redis_client.ping()
            
            # Load alert rules
            await self._load_alert_rules()
            
            # Start delivery worker
            asyncio.create_task(self._delivery_worker())
            
            logger.info("Security alerting service initialized successfully")
            self.is_initialized = True
            
        except Exception as e:
            logger.error(f"Failed to initialize security alerting service: {e}")
            raise
    
    async def process_security_event(
        self,
        event_type: str,
        event_data: Dict[str, Any],
        severity: str = "medium",
        correlation_id: Optional[str] = None
    ) -> List[str]:
        """
        Process security event and trigger alerts based on rules.
        
        Args:
            event_type: Type of security event
            event_data: Event data and context
            severity: Event severity level
            correlation_id: Optional correlation ID for related events
            
        Returns:
            List of alert IDs created
        """
        try:
            created_alerts = []
            
            # Find matching alert rules
            matching_rules = await self._find_matching_rules(event_type, event_data, severity)
            
            for rule in matching_rules:
                # Check cooldown period
                if await self._is_in_cooldown(rule.id, event_data):
                    logger.debug(f"Alert rule {rule.id} is in cooldown, skipping")
                    continue
                
                # Create alert
                alert = await self._create_alert(rule, event_type, event_data, correlation_id)
                
                if alert:
                    created_alerts.append(alert.id)
                    
                    # Queue for delivery
                    await self.delivery_queue.put(alert)
                    
                    # Update cooldown
                    await self._update_cooldown(rule.id, event_data)
            
            # Log alert creation
            if created_alerts:
                await audit_logger.log_security_event(
                    event_type="security_alerts_created",
                    severity=AuditEventSeverity.MEDIUM,
                    metadata={
                        "original_event_type": event_type,
                        "alerts_created": created_alerts,
                        "correlation_id": correlation_id
                    }
                )
            
            return created_alerts
            
        except Exception as e:
            logger.error(f"Error processing security event for alerting: {e}")
            return []
    
    async def create_manual_alert(
        self,
        title: str,
        description: str,
        severity: AlertSeverity,
        channels: List[AlertChannel],
        recipients: List[str],
        event_data: Optional[Dict[str, Any]] = None,
        created_by: Optional[str] = None
    ) -> str:
        """
        Create manual security alert.
        
        Args:
            title: Alert title
            description: Alert description
            severity: Alert severity
            channels: Delivery channels
            recipients: Alert recipients
            event_data: Optional event data
            created_by: User who created the alert
            
        Returns:
            Alert ID
        """
        try:
            alert_id = str(uuid.uuid4())
            
            alert = SecurityAlert(
                id=alert_id,
                rule_id="manual",
                title=title,
                description=description,
                severity=severity,
                status=AlertStatus.PENDING,
                channels=channels,
                recipients=recipients,
                event_data=event_data or {},
                correlation_id=None,
                created_at=datetime.utcnow(),
                sent_at=None,
                acknowledged_at=None,
                acknowledged_by=None,
                resolved_at=None,
                resolved_by=None,
                delivery_attempts=0,
                delivery_failures=[],
                metadata={"created_by": created_by, "manual": True}
            )
            
            # Store alert
            self.active_alerts[alert_id] = alert
            
            # Queue for delivery
            await self.delivery_queue.put(alert)
            
            # Log manual alert creation
            await audit_logger.log_security_event(
                event_type="manual_alert_created",
                severity=AuditEventSeverity.MEDIUM,
                user_id=created_by,
                metadata={
                    "alert_id": alert_id,
                    "title": title,
                    "severity": severity.value,
                    "channels": [c.value for c in channels]
                }
            )
            
            return alert_id
            
        except Exception as e:
            logger.error(f"Error creating manual alert: {e}")
            raise
    
    async def acknowledge_alert(
        self,
        alert_id: str,
        acknowledged_by: str,
        notes: Optional[str] = None
    ) -> bool:
        """
        Acknowledge security alert.
        
        Args:
            alert_id: Alert identifier
            acknowledged_by: User acknowledging the alert
            notes: Optional acknowledgment notes
            
        Returns:
            True if successfully acknowledged
        """
        try:
            alert = self.active_alerts.get(alert_id)
            if not alert:
                logger.warning(f"Alert {alert_id} not found for acknowledgment")
                return False
            
            if alert.status == AlertStatus.ACKNOWLEDGED:
                logger.info(f"Alert {alert_id} already acknowledged")
                return True
            
            # Update alert status
            alert.status = AlertStatus.ACKNOWLEDGED
            alert.acknowledged_at = datetime.utcnow()
            alert.acknowledged_by = acknowledged_by
            
            if notes:
                alert.metadata["acknowledgment_notes"] = notes
            
            # Store updated alert
            await self._store_alert(alert)
            
            # Log acknowledgment
            await audit_logger.log_security_event(
                event_type="alert_acknowledged",
                severity=AuditEventSeverity.LOW,
                user_id=acknowledged_by,
                metadata={
                    "alert_id": alert_id,
                    "notes": notes
                }
            )
            
            logger.info(f"Alert {alert_id} acknowledged by {acknowledged_by}")
            return True
            
        except Exception as e:
            logger.error(f"Error acknowledging alert {alert_id}: {e}")
            return False
    
    async def resolve_alert(
        self,
        alert_id: str,
        resolved_by: str,
        resolution_notes: Optional[str] = None
    ) -> bool:
        """
        Resolve security alert.
        
        Args:
            alert_id: Alert identifier
            resolved_by: User resolving the alert
            resolution_notes: Optional resolution notes
            
        Returns:
            True if successfully resolved
        """
        try:
            alert = self.active_alerts.get(alert_id)
            if not alert:
                logger.warning(f"Alert {alert_id} not found for resolution")
                return False
            
            if alert.status == AlertStatus.RESOLVED:
                logger.info(f"Alert {alert_id} already resolved")
                return True
            
            # Update alert status
            alert.status = AlertStatus.RESOLVED
            alert.resolved_at = datetime.utcnow()
            alert.resolved_by = resolved_by
            
            if resolution_notes:
                alert.metadata["resolution_notes"] = resolution_notes
            
            # Store updated alert
            await self._store_alert(alert)
            
            # Remove from active alerts
            del self.active_alerts[alert_id]
            
            # Log resolution
            await audit_logger.log_security_event(
                event_type="alert_resolved",
                severity=AuditEventSeverity.LOW,
                user_id=resolved_by,
                metadata={
                    "alert_id": alert_id,
                    "resolution_notes": resolution_notes
                }
            )
            
            logger.info(f"Alert {alert_id} resolved by {resolved_by}")
            return True
            
        except Exception as e:
            logger.error(f"Error resolving alert {alert_id}: {e}")
            return False
    
    async def get_active_alerts(
        self,
        severity_filter: Optional[AlertSeverity] = None,
        status_filter: Optional[AlertStatus] = None,
        limit: int = 100
    ) -> List[SecurityAlert]:
        """
        Get active security alerts with optional filters.
        
        Args:
            severity_filter: Filter by severity level
            status_filter: Filter by alert status
            limit: Maximum number of alerts to return
            
        Returns:
            List of matching alerts
        """
        try:
            alerts = list(self.active_alerts.values())
            
            # Apply filters
            if severity_filter:
                alerts = [a for a in alerts if a.severity == severity_filter]
            
            if status_filter:
                alerts = [a for a in alerts if a.status == status_filter]
            
            # Sort by creation time (newest first)
            alerts.sort(key=lambda a: a.created_at, reverse=True)
            
            return alerts[:limit]
            
        except Exception as e:
            logger.error(f"Error getting active alerts: {e}")
            return []
    
    async def get_alert_statistics(
        self,
        time_window_hours: int = 24
    ) -> Dict[str, Any]:
        """
        Get alert statistics for monitoring dashboard.
        
        Args:
            time_window_hours: Time window for statistics
            
        Returns:
            Alert statistics
        """
        try:
            start_time = datetime.utcnow() - timedelta(hours=time_window_hours)
            
            # Get recent alerts from audit log
            alert_events = await audit_logger.search_events(
                event_type="security_alerts_created",
                start_date=start_time,
                limit=1000
            )
            
            # Calculate statistics
            total_alerts = len(alert_events)
            alerts_by_severity = {"info": 0, "warning": 0, "critical": 0, "emergency": 0}
            alerts_by_channel = {}
            alert_response_times = []
            
            for event in alert_events:
                metadata = event.get("metadata", {})
                alerts_created = metadata.get("alerts_created", [])
                
                for alert_id in alerts_created:
                    alert = self.active_alerts.get(alert_id)
                    if alert:
                        # Severity distribution
                        alerts_by_severity[alert.severity.value] += 1
                        
                        # Channel distribution
                        for channel in alert.channels:
                            channel_name = channel.value
                            alerts_by_channel[channel_name] = alerts_by_channel.get(channel_name, 0) + 1
                        
                        # Response time (if acknowledged)
                        if alert.acknowledged_at:
                            response_time = (alert.acknowledged_at - alert.created_at).total_seconds()
                            alert_response_times.append(response_time)
            
            # Calculate average response time
            avg_response_time = 0
            if alert_response_times:
                avg_response_time = sum(alert_response_times) / len(alert_response_times)
            
            return {
                "time_window_hours": time_window_hours,
                "total_alerts": total_alerts,
                "active_alerts": len(self.active_alerts),
                "alerts_by_severity": alerts_by_severity,
                "alerts_by_channel": alerts_by_channel,
                "average_response_time_seconds": round(avg_response_time, 2),
                "alert_rules_active": len([r for r in self.alert_rules.values() if r.is_active])
            }
            
        except Exception as e:
            logger.error(f"Error getting alert statistics: {e}")
            return {"error": str(e)}
    
    async def _find_matching_rules(
        self,
        event_type: str,
        event_data: Dict[str, Any],
        severity: str
    ) -> List[AlertRule]:
        """Find alert rules matching the event."""
        matching_rules = []
        
        for rule in self.alert_rules.values():
            if not rule.is_active:
                continue
            
            # Check rule conditions
            if await self._evaluate_rule_conditions(rule, event_type, event_data, severity):
                matching_rules.append(rule)
        
        return matching_rules
    
    async def _evaluate_rule_conditions(
        self,
        rule: AlertRule,
        event_type: str,
        event_data: Dict[str, Any],
        severity: str
    ) -> bool:
        """Evaluate if rule conditions match the event."""
        try:
            conditions = rule.conditions
            
            # Check event type
            if "event_types" in conditions:
                if event_type not in conditions["event_types"]:
                    return False
            
            # Check severity
            if "min_severity" in conditions:
                severity_levels = {"low": 1, "medium": 2, "high": 3, "critical": 4}
                event_severity_level = severity_levels.get(severity, 1)
                min_severity_level = severity_levels.get(conditions["min_severity"], 1)
                
                if event_severity_level < min_severity_level:
                    return False
            
            # Check threat score
            if "min_threat_score" in conditions:
                threat_score = event_data.get("threat_score", 0)
                if threat_score < conditions["min_threat_score"]:
                    return False
            
            # Check IP address patterns
            if "ip_patterns" in conditions:
                ip_address = event_data.get("ip_address", "")
                patterns = conditions["ip_patterns"]
                
                if not any(pattern in ip_address for pattern in patterns):
                    return False
            
            # Check user patterns
            if "user_patterns" in conditions:
                user_id = event_data.get("user_id", "")
                patterns = conditions["user_patterns"]
                
                if not any(pattern in user_id for pattern in patterns):
                    return False
            
            return True
            
        except Exception as e:
            logger.error(f"Error evaluating rule conditions: {e}")
            return False
    
    async def _create_alert(
        self,
        rule: AlertRule,
        event_type: str,
        event_data: Dict[str, Any],
        correlation_id: Optional[str]
    ) -> Optional[SecurityAlert]:
        """Create security alert from rule and event."""
        try:
            alert_id = str(uuid.uuid4())
            
            # Generate alert title and description
            title = await self._generate_alert_title(rule, event_type, event_data)
            description = await self._generate_alert_description(rule, event_type, event_data)
            
            alert = SecurityAlert(
                id=alert_id,
                rule_id=rule.id,
                title=title,
                description=description,
                severity=rule.severity,
                status=AlertStatus.PENDING,
                channels=rule.channels,
                recipients=rule.recipients,
                event_data=event_data,
                correlation_id=correlation_id,
                created_at=datetime.utcnow(),
                sent_at=None,
                acknowledged_at=None,
                acknowledged_by=None,
                resolved_at=None,
                resolved_by=None,
                delivery_attempts=0,
                delivery_failures=[],
                metadata={"rule_name": rule.name}
            )
            
            # Store alert
            self.active_alerts[alert_id] = alert
            await self._store_alert(alert)
            
            return alert
            
        except Exception as e:
            logger.error(f"Error creating alert: {e}")
            return None
    
    async def _generate_alert_title(
        self,
        rule: AlertRule,
        event_type: str,
        event_data: Dict[str, Any]
    ) -> str:
        """Generate alert title."""
        threat_score = event_data.get("threat_score", 0)
        ip_address = event_data.get("ip_address", "unknown")
        
        return f"Security Alert: {event_type.replace('_', ' ').title()} (Score: {threat_score}) from {ip_address}"
    
    async def _generate_alert_description(
        self,
        rule: AlertRule,
        event_type: str,
        event_data: Dict[str, Any]
    ) -> str:
        """Generate alert description."""
        description_parts = [
            f"Rule: {rule.name}",
            f"Event Type: {event_type}",
            f"Timestamp: {datetime.utcnow().isoformat()}",
        ]
        
        if "threat_score" in event_data:
            description_parts.append(f"Threat Score: {event_data['threat_score']}")
        
        if "ip_address" in event_data:
            description_parts.append(f"IP Address: {event_data['ip_address']}")
        
        if "user_id" in event_data:
            description_parts.append(f"User ID: {event_data['user_id']}")
        
        return "\n".join(description_parts)
    
    async def _delivery_worker(self):
        """Background worker for alert delivery."""
        while True:
            try:
                # Get alert from queue
                alert = await self.delivery_queue.get()
                
                # Deliver alert through all channels
                await self._deliver_alert(alert)
                
                # Mark task as done
                self.delivery_queue.task_done()
                
            except Exception as e:
                logger.error(f"Error in alert delivery worker: {e}")
                await asyncio.sleep(5)  # Wait before retrying
    
    async def _deliver_alert(self, alert: SecurityAlert):
        """Deliver alert through all configured channels."""
        try:
            delivery_results = []
            
            for channel in alert.channels:
                for recipient in alert.recipients:
                    try:
                        result = await self._deliver_to_channel(alert, channel, recipient)
                        delivery_results.append(result)
                        
                    except Exception as e:
                        logger.error(f"Error delivering alert {alert.id} to {channel.value}: {e}")
                        
                        failure = {
                            "channel": channel.value,
                            "recipient": recipient,
                            "error": str(e),
                            "timestamp": datetime.utcnow().isoformat()
                        }
                        alert.delivery_failures.append(failure)
            
            # Update alert status
            successful_deliveries = [r for r in delivery_results if r.success]
            
            if successful_deliveries:
                alert.status = AlertStatus.SENT
                alert.sent_at = datetime.utcnow()
            else:
                alert.status = AlertStatus.FAILED
            
            alert.delivery_attempts += 1
            
            # Store updated alert
            await self._store_alert(alert)
            
            logger.info(
                f"Alert {alert.id} delivery completed: "
                f"{len(successful_deliveries)}/{len(delivery_results)} successful"
            )
            
        except Exception as e:
            logger.error(f"Error delivering alert {alert.id}: {e}")
    
    async def _deliver_to_channel(
        self,
        alert: SecurityAlert,
        channel: AlertChannel,
        recipient: str
    ) -> AlertDeliveryResult:
        """Deliver alert to specific channel and recipient."""
        try:
            delivery_time = datetime.utcnow()
            
            if channel == AlertChannel.EMAIL:
                success, error, response = await self._send_email_alert(alert, recipient)
            elif channel == AlertChannel.WEBHOOK:
                success, error, response = await self._send_webhook_alert(alert, recipient)
            elif channel == AlertChannel.SLACK:
                success, error, response = await self._send_slack_alert(alert, recipient)
            else:
                success, error, response = False, f"Unsupported channel: {channel.value}", None
            
            return AlertDeliveryResult(
                alert_id=alert.id,
                channel=channel,
                recipient=recipient,
                success=success,
                delivery_time=delivery_time,
                error_message=error,
                response_data=response
            )
            
        except Exception as e:
            logger.error(f"Error delivering to {channel.value}: {e}")
            return AlertDeliveryResult(
                alert_id=alert.id,
                channel=channel,
                recipient=recipient,
                success=False,
                delivery_time=datetime.utcnow(),
                error_message=str(e),
                response_data=None
            )
    
    async def _send_email_alert(
        self,
        alert: SecurityAlert,
        recipient: str
    ) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        """Send alert via email."""
        try:
            # Create email message
            msg = MIMEMultipart()
            msg['From'] = settings.SMTP_FROM_EMAIL
            msg['To'] = recipient
            msg['Subject'] = f"[{alert.severity.value.upper()}] {alert.title}"
            
            # Create email body
            body = f"""
Security Alert Notification

Title: {alert.title}
Severity: {alert.severity.value.upper()}
Time: {alert.created_at.isoformat()}

Description:
{alert.description}

Event Data:
{json.dumps(alert.event_data, indent=2)}

Alert ID: {alert.id}
Rule ID: {alert.rule_id}

This is an automated security alert. Please review and take appropriate action.
"""
            
            msg.attach(MIMEText(body, 'plain'))
            
            # Send email
            with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT) as server:
                if settings.SMTP_USE_TLS:
                    server.starttls()
                if settings.SMTP_USERNAME and settings.SMTP_PASSWORD:
                    server.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
                
                server.send_message(msg)
            
            return True, None, {"recipient": recipient, "message_id": alert.id}
            
        except Exception as e:
            return False, str(e), None
    
    async def _send_webhook_alert(
        self,
        alert: SecurityAlert,
        webhook_url: str
    ) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        """Send alert via webhook."""
        try:
            payload = {
                "alert_id": alert.id,
                "title": alert.title,
                "description": alert.description,
                "severity": alert.severity.value,
                "status": alert.status.value,
                "created_at": alert.created_at.isoformat(),
                "event_data": alert.event_data,
                "metadata": alert.metadata
            }
            
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    webhook_url,
                    json=payload,
                    timeout=30.0
                )
                response.raise_for_status()
            
            return True, None, {"status_code": response.status_code, "response": response.text}
            
        except Exception as e:
            return False, str(e), None
    
    async def _send_slack_alert(
        self,
        alert: SecurityAlert,
        webhook_url: str
    ) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        """Send alert via Slack webhook."""
        try:
            # Determine color based on severity
            color_map = {
                AlertSeverity.INFO: "#36a64f",
                AlertSeverity.WARNING: "#ff9500",
                AlertSeverity.CRITICAL: "#ff0000",
                AlertSeverity.EMERGENCY: "#8b0000"
            }
            
            payload = {
                "attachments": [
                    {
                        "color": color_map.get(alert.severity, "#36a64f"),
                        "title": alert.title,
                        "text": alert.description,
                        "fields": [
                            {
                                "title": "Severity",
                                "value": alert.severity.value.upper(),
                                "short": True
                            },
                            {
                                "title": "Alert ID",
                                "value": alert.id,
                                "short": True
                            },
                            {
                                "title": "Time",
                                "value": alert.created_at.isoformat(),
                                "short": False
                            }
                        ],
                        "footer": "Security Monitoring System",
                        "ts": int(alert.created_at.timestamp())
                    }
                ]
            }
            
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    webhook_url,
                    json=payload,
                    timeout=30.0
                )
                response.raise_for_status()
            
            return True, None, {"status_code": response.status_code}
            
        except Exception as e:
            return False, str(e), None
    
    async def _load_alert_rules(self):
        """Load alert rules from configuration."""
        try:
            # Default alert rules
            default_rules = [
                {
                    "id": "high_threat_score",
                    "name": "High Threat Score Alert",
                    "description": "Alert for events with high threat scores",
                    "conditions": {
                        "min_threat_score": 70,
                        "event_types": ["login_attempt", "failed_login", "password_reset_request"]
                    },
                    "severity": "critical",
                    "channels": ["email", "webhook"],
                    "recipients": ["security@company.com", "https://hooks.slack.com/webhook"],
                    "cooldown_minutes": 15,
                    "escalation_rules": [],
                    "is_active": True
                },
                {
                    "id": "multiple_failed_logins",
                    "name": "Multiple Failed Login Attempts",
                    "description": "Alert for multiple failed login attempts",
                    "conditions": {
                        "event_types": ["failed_login"],
                        "min_severity": "medium"
                    },
                    "severity": "warning",
                    "channels": ["email"],
                    "recipients": ["security@company.com"],
                    "cooldown_minutes": 30,
                    "escalation_rules": [],
                    "is_active": True
                },
                {
                    "id": "security_incident",
                    "name": "Security Incident Created",
                    "description": "Alert when security incidents are created",
                    "conditions": {
                        "event_types": ["security_incident_created"],
                        "min_severity": "high"
                    },
                    "severity": "emergency",
                    "channels": ["email", "slack"],
                    "recipients": ["security@company.com", "https://hooks.slack.com/webhook"],
                    "cooldown_minutes": 5,
                    "escalation_rules": [],
                    "is_active": True
                }
            ]
            
            # Convert to AlertRule objects
            for rule_data in default_rules:
                rule = AlertRule(
                    id=rule_data["id"],
                    name=rule_data["name"],
                    description=rule_data["description"],
                    conditions=rule_data["conditions"],
                    severity=AlertSeverity(rule_data["severity"]),
                    channels=[AlertChannel(c) for c in rule_data["channels"]],
                    recipients=rule_data["recipients"],
                    cooldown_minutes=rule_data["cooldown_minutes"],
                    escalation_rules=rule_data["escalation_rules"],
                    is_active=rule_data["is_active"],
                    created_at=datetime.utcnow(),
                    updated_at=datetime.utcnow()
                )
                
                self.alert_rules[rule.id] = rule
            
            logger.info(f"Loaded {len(self.alert_rules)} alert rules")
            
        except Exception as e:
            logger.error(f"Error loading alert rules: {e}")
    
    async def _is_in_cooldown(self, rule_id: str, event_data: Dict[str, Any]) -> bool:
        """Check if alert rule is in cooldown period."""
        try:
            rule = self.alert_rules.get(rule_id)
            if not rule or rule.cooldown_minutes <= 0:
                return False
            
            # Create cooldown key based on rule and event characteristics
            cooldown_key = f"{rule_id}:{event_data.get('ip_address', 'unknown')}"
            
            last_alert_time = self.alert_cooldowns.get(cooldown_key)
            if not last_alert_time:
                return False
            
            cooldown_period = timedelta(minutes=rule.cooldown_minutes)
            return datetime.utcnow() - last_alert_time < cooldown_period
            
        except Exception as e:
            logger.error(f"Error checking cooldown: {e}")
            return False
    
    async def _update_cooldown(self, rule_id: str, event_data: Dict[str, Any]):
        """Update cooldown timestamp for alert rule."""
        try:
            cooldown_key = f"{rule_id}:{event_data.get('ip_address', 'unknown')}"
            self.alert_cooldowns[cooldown_key] = datetime.utcnow()
            
        except Exception as e:
            logger.error(f"Error updating cooldown: {e}")
    
    async def _store_alert(self, alert: SecurityAlert):
        """Store alert in persistent storage."""
        try:
            if self.redis_client:
                alert_data = asdict(alert)
                alert_data["created_at"] = alert.created_at.isoformat()
                alert_data["sent_at"] = alert.sent_at.isoformat() if alert.sent_at else None
                alert_data["acknowledged_at"] = alert.acknowledged_at.isoformat() if alert.acknowledged_at else None
                alert_data["resolved_at"] = alert.resolved_at.isoformat() if alert.resolved_at else None
                alert_data["severity"] = alert.severity.value
                alert_data["status"] = alert.status.value
                alert_data["channels"] = [c.value for c in alert.channels]
                
                await self.redis_client.setex(
                    f"security_alert:{alert.id}",
                    86400 * 7,  # 7 days
                    json.dumps(alert_data)
                )
                
        except Exception as e:
            logger.error(f"Error storing alert {alert.id}: {e}")


# Global instance for use across the application
security_alerting_service = SecurityAlertingService()