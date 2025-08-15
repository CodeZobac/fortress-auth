"""
Comprehensive Threat Monitoring Service Integration.

This service integrates all threat detection components:
- Threat Detection Engine
- AI-Powered Threat Intelligence
- Audit Logging with Tamper-Proof Storage
- Automated Incident Response
- Real-time Security Monitoring
"""

import asyncio
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, asdict
import logging
import uuid

from app.config import settings
from app.utils.logging import get_service_logger
from app.services.threat_detector import (
    ThreatDetectionEngine, 
    SecurityEvent, 
    ThreatLevel,
    SecurityEventType,
    threat_detector
)
from app.services.ai_threat_intelligence import (
    AIThreatIntelligenceService,
    BehavioralPattern,
    ThreatCategory,
    ai_threat_intelligence
)
from app.services.audit_logger import (
    AuditLogger,
    AuditEventCategory,
    AuditEventSeverity,
    audit_logger
)
from app.services.ip_geolocation_service import IPGeolocationService

logger = get_service_logger("threat_monitoring_service")



@dataclass
class ThreatMonitoringResult:
    """Comprehensive threat monitoring result."""
    event_id: str
    threat_detected: bool
    threat_level: str
    threat_category: str
    confidence_score: float
    risk_score: int
    threat_indicators: List[str]
    response_actions: List[str]
    ai_analysis: Optional[Dict[str, Any]]
    audit_event_id: str
    incident_id: Optional[str]
    monitoring_timestamp: datetime


class ThreatMonitoringService:
    """
    Comprehensive threat monitoring service that integrates all security components.
    
    Provides unified threat detection, AI analysis, audit logging, and automated response
    for authentication and security events.
    """
    
    def __init__(self):
        self.threat_detector = threat_detector
        self.ai_intelligence = ai_threat_intelligence
        self.audit_logger = audit_logger
        self.ip_geo_service = IPGeolocationService()
        self.is_initialized = False
        
    async def initialize(self):
        """Initialize all threat monitoring components."""
        try:
            # Initialize threat detection engine
            await self.threat_detector.initialize()
            
            # Initialize other components as needed
            logger.info("Threat monitoring service initialized successfully")
            self.is_initialized = True
            
        except Exception as e:
            logger.error(f"Failed to initialize threat monitoring service: {e}")
            raise
    
    async def monitor_authentication_attempt(
        self,
        user_id: Optional[str],
        email: str,
        ip_address: str,
        user_agent: str,
        device_fingerprint: Dict[str, Any],
        success: bool,
        session_data: Optional[Dict[str, Any]] = None
    ) -> ThreatMonitoringResult:
        """
        Comprehensive monitoring of authentication attempts.
        
        Args:
            user_id: User identifier (None for failed attempts)
            email: Email address used in attempt
            ip_address: Client IP address
            user_agent: Client user agent string
            device_fingerprint: Device fingerprinting data
            success: Whether authentication was successful
            session_data: Additional session context
            
        Returns:
            Comprehensive threat monitoring result
        """
        try:
            monitoring_timestamp = datetime.utcnow()
            session_data = session_data or {}
            
            # Get IP geolocation data
            geo_data = await self.ip_geo_service.get_location_data(ip_address)
            session_data["geo_data"] = geo_data
            session_data["device_fingerprint"] = device_fingerprint
            
            # Step 1: Core threat detection analysis
            security_event = await self.threat_detector.analyze_login_attempt(
                user_id=user_id,
                ip_address=ip_address,
                user_agent=user_agent,
                device_fingerprint=device_fingerprint,
                session_data=session_data
            )
            
            # Step 2: Create behavioral pattern for AI analysis
            behavioral_pattern = await self._create_behavioral_pattern(
                user_id, ip_address, user_agent, success
            )
            
            # Step 3: AI-powered threat analysis
            ai_analysis = None
            if behavioral_pattern:
                try:
                    ai_analysis = await self.ai_intelligence.analyze_behavioral_pattern(
                        behavioral_pattern,
                        await self._get_historical_context(user_id)
                    )
                except Exception as e:
                    logger.warning(f"AI analysis failed, continuing with rule-based detection: {e}")
            
            # Step 4: Combine threat scores and determine final assessment
            final_threat_level, final_risk_score, combined_indicators = self._combine_threat_assessments(
                security_event, ai_analysis
            )
            
            # Step 5: Enhanced response actions based on combined analysis
            response_actions = security_event.response_actions.copy()
            if ai_analysis and ai_analysis.recommended_actions:
                response_actions.extend(ai_analysis.recommended_actions)
            
            # Remove duplicates while preserving order
            response_actions = list(dict.fromkeys(response_actions))
            
            # Step 6: Comprehensive audit logging
            audit_event_id = await self.audit_logger.log_authentication_event(
                event_type="login_attempt" if success else "failed_login",
                user_id=user_id,
                session_id=security_event.session_id,
                success=success,
                ip_address=ip_address,
                user_agent=user_agent,
                device_fingerprint=device_fingerprint,
                threat_score=final_risk_score,
                metadata={
                    "email": email,
                    "geo_data": geo_data,
                    "security_event_id": security_event.event_id,
                    "ai_analysis": asdict(ai_analysis) if ai_analysis else None,
                    "combined_threat_indicators": combined_indicators
                }
            )
            
            # Step 7: Create security incident if threat level is high
            incident_id = None
            if final_threat_level in ["high", "critical"]:
                incident_id = await self._create_security_incident(
                    security_event, ai_analysis, final_threat_level, final_risk_score
                )
            
            # Step 8: Execute automated response actions
            if response_actions:
                await self._execute_response_actions(
                    response_actions, security_event, final_threat_level
                )
            
            # Create comprehensive monitoring result
            result = ThreatMonitoringResult(
                event_id=security_event.event_id,
                threat_detected=final_risk_score > 30,
                threat_level=final_threat_level,
                threat_category=ai_analysis.threat_category.value if ai_analysis else "unknown",
                confidence_score=ai_analysis.confidence_score if ai_analysis else 0.5,
                risk_score=final_risk_score,
                threat_indicators=combined_indicators,
                response_actions=response_actions,
                ai_analysis=asdict(ai_analysis) if ai_analysis else None,
                audit_event_id=audit_event_id,
                incident_id=incident_id,
                monitoring_timestamp=monitoring_timestamp
            )
            
            # Log comprehensive monitoring result
            logger.info(
                f"Authentication monitoring completed: "
                f"threat_detected={result.threat_detected}, "
                f"threat_level={result.threat_level}, "
                f"risk_score={result.risk_score}, "
                f"user_id={user_id}, "
                f"ip={ip_address}"
            )
            
            return result
            
        except Exception as e:
            logger.error(f"Error in authentication monitoring: {e}")
            
            # Create fallback result
            fallback_audit_id = await self.audit_logger.log_authentication_event(
                event_type="monitoring_error",
                user_id=user_id,
                success=False,
                ip_address=ip_address,
                user_agent=user_agent,
                error_message=str(e),
                metadata={"email": email, "error": "monitoring_system_error"}
            )
            
            return ThreatMonitoringResult(
                event_id="monitoring_error",
                threat_detected=True,  # Assume threat when monitoring fails
                threat_level="medium",
                threat_category="unknown",
                confidence_score=0.0,
                risk_score=50,  # Medium risk for monitoring failures
                threat_indicators=["monitoring_system_error"],
                response_actions=["manual_review_required"],
                ai_analysis=None,
                audit_event_id=fallback_audit_id,
                incident_id=None,
                monitoring_timestamp=datetime.utcnow()
            )
    
    async def monitor_password_reset_attempt(
        self,
        email: str,
        ip_address: str,
        user_agent: str,
        success: bool,
        metadata: Optional[Dict[str, Any]] = None
    ) -> ThreatMonitoringResult:
        """
        Monitor password reset attempts for threats.
        
        Args:
            email: Email address for password reset
            ip_address: Client IP address
            user_agent: Client user agent string
            success: Whether reset request was successful
            metadata: Additional context data
            
        Returns:
            Threat monitoring result
        """
        try:
            monitoring_timestamp = datetime.utcnow()
            metadata = metadata or {}
            
            # Get IP geolocation
            geo_data = await self.ip_geo_service.get_location_data(ip_address)
            
            # Analyze for password reset abuse patterns
            reset_pattern = await self._analyze_password_reset_pattern(
                email, ip_address, user_agent
            )
            
            # Calculate threat score based on reset patterns
            threat_score = 0
            threat_indicators = []
            response_actions = []
            
            if reset_pattern["excessive_requests"]:
                threat_score += 40
                threat_indicators.append("excessive_reset_requests")
                response_actions.append("rate_limit_reset_requests")
            
            if reset_pattern["suspicious_timing"]:
                threat_score += 30
                threat_indicators.append("suspicious_timing_pattern")
                response_actions.append("progressive_delay_applied")
            
            if reset_pattern["ip_reputation_low"]:
                threat_score += 25
                threat_indicators.append("low_ip_reputation")
                response_actions.append("enhanced_verification_required")
            
            # Determine threat level
            if threat_score >= 80:
                threat_level = "critical"
            elif threat_score >= 60:
                threat_level = "high"
            elif threat_score >= 30:
                threat_level = "medium"
            else:
                threat_level = "low"
            
            # Log audit event
            audit_event_id = await self.audit_logger.log_authentication_event(
                event_type="password_reset_request",
                success=success,
                ip_address=ip_address,
                user_agent=user_agent,
                threat_score=threat_score,
                metadata={
                    "email": email,
                    "geo_data": geo_data,
                    "reset_pattern": reset_pattern,
                    **metadata
                }
            )
            
            # Create security incident for high-threat resets
            incident_id = None
            if threat_level in ["high", "critical"]:
                incident_id = await self._create_password_reset_incident(
                    email, ip_address, threat_level, threat_score, reset_pattern
                )
            
            return ThreatMonitoringResult(
                event_id=f"pwd_reset_{uuid.uuid4().hex[:8]}",
                threat_detected=threat_score > 30,
                threat_level=threat_level,
                threat_category="password_reset_abuse",
                confidence_score=0.8 if threat_score > 50 else 0.5,
                risk_score=threat_score,
                threat_indicators=threat_indicators,
                response_actions=response_actions,
                ai_analysis=None,
                audit_event_id=audit_event_id,
                incident_id=incident_id,
                monitoring_timestamp=monitoring_timestamp
            )
            
        except Exception as e:
            logger.error(f"Error monitoring password reset attempt: {e}")
            
            # Fallback audit logging
            fallback_audit_id = await self.audit_logger.log_authentication_event(
                event_type="password_reset_monitoring_error",
                success=False,
                ip_address=ip_address,
                error_message=str(e),
                metadata={"email": email}
            )
            
            return ThreatMonitoringResult(
                event_id="pwd_reset_error",
                threat_detected=True,
                threat_level="medium",
                threat_category="monitoring_error",
                confidence_score=0.0,
                risk_score=50,
                threat_indicators=["monitoring_error"],
                response_actions=["manual_review_required"],
                ai_analysis=None,
                audit_event_id=fallback_audit_id,
                incident_id=None,
                monitoring_timestamp=datetime.utcnow()
            )
    
    async def get_threat_summary(
        self,
        time_window_hours: int = 24,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Get comprehensive threat summary for monitoring dashboard.
        
        Args:
            time_window_hours: Time window for analysis
            user_id: Filter by specific user
            ip_address: Filter by specific IP
            
        Returns:
            Threat summary data
        """
        try:
            start_time = datetime.utcnow() - timedelta(hours=time_window_hours)
            
            # Search audit events
            events = await self.audit_logger.search_events(
                start_date=start_time,
                user_id=user_id,
                ip_address=ip_address,
                limit=1000
            )
            
            # Analyze events for summary
            summary = {
                "time_window_hours": time_window_hours,
                "total_events": len(events),
                "threat_events": 0,
                "high_risk_events": 0,
                "unique_ips": set(),
                "unique_users": set(),
                "event_types": {},
                "threat_categories": {},
                "top_threat_indicators": {},
                "response_actions_taken": {},
                "average_threat_score": 0,
                "peak_threat_time": None,
                "geographic_distribution": {}
            }
            
            total_threat_score = 0
            threat_scores_by_hour = {}
            
            for event in events:
                threat_score = event.get("threat_score", 0)
                event_type = event.get("event_type", "unknown")
                ip = event.get("ip_address")
                user = event.get("user_id")
                
                # Count threat events
                if threat_score > 30:
                    summary["threat_events"] += 1
                if threat_score > 70:
                    summary["high_risk_events"] += 1
                
                # Track unique IPs and users
                if ip:
                    summary["unique_ips"].add(ip)
                if user:
                    summary["unique_users"].add(user)
                
                # Event type distribution
                summary["event_types"][event_type] = summary["event_types"].get(event_type, 0) + 1
                
                # Threat score analysis
                total_threat_score += threat_score
                
                # Time-based threat analysis
                event_time = datetime.fromisoformat(event.get("timestamp", ""))
                hour_key = event_time.strftime("%Y-%m-%d %H:00")
                if hour_key not in threat_scores_by_hour:
                    threat_scores_by_hour[hour_key] = []
                threat_scores_by_hour[hour_key].append(threat_score)
                
                # Geographic analysis
                geo_data = event.get("metadata", {}).get("geo_data", {})
                if geo_data and "country" in geo_data:
                    country = geo_data["country"]
                    summary["geographic_distribution"][country] = \
                        summary["geographic_distribution"].get(country, 0) + 1
            
            # Calculate averages and peaks
            if events:
                summary["average_threat_score"] = total_threat_score / len(events)
            
            # Find peak threat time
            if threat_scores_by_hour:
                peak_hour = max(threat_scores_by_hour.keys(), 
                              key=lambda h: sum(threat_scores_by_hour[h]))
                summary["peak_threat_time"] = peak_hour
            
            # Convert sets to counts
            summary["unique_ips"] = len(summary["unique_ips"])
            summary["unique_users"] = len(summary["unique_users"])
            
            return summary
            
        except Exception as e:
            logger.error(f"Error generating threat summary: {e}")
            return {
                "error": str(e),
                "time_window_hours": time_window_hours,
                "total_events": 0
            }
    
    async def _create_behavioral_pattern(
        self,
        user_id: Optional[str],
        ip_address: str,
        user_agent: str,
        success: bool
    ) -> Optional[BehavioralPattern]:
        """Create behavioral pattern for AI analysis."""
        try:
            # This would typically query recent authentication attempts
            # For now, we'll create a basic pattern
            
            return BehavioralPattern(
                user_id=user_id,
                ip_address=ip_address,
                time_window="15_minutes",
                login_attempts=1,  # This would be calculated from recent attempts
                failed_attempts=0 if success else 1,
                unique_user_agents=1,
                geographic_locations=["unknown"],  # Would be populated from geo service
                time_patterns=[datetime.utcnow().hour],
                success_rate=1.0 if success else 0.0,
                velocity_score=1.0  # Would be calculated based on attempt frequency
            )
            
        except Exception as e:
            logger.error(f"Error creating behavioral pattern: {e}")
            return None
    
    async def _get_historical_context(self, user_id: Optional[str]) -> Optional[Dict[str, Any]]:
        """Get historical context for AI analysis."""
        if not user_id:
            return None
        
        try:
            # This would query historical user behavior
            # For now, return basic context
            return {
                "avg_daily_logins": 2,
                "typical_failure_rate": 5,
                "known_regions": ["US", "CA"],
                "account_age_days": 30
            }
            
        except Exception as e:
            logger.error(f"Error getting historical context: {e}")
            return None
    
    def _combine_threat_assessments(
        self,
        security_event: SecurityEvent,
        ai_analysis: Optional[Any]
    ) -> Tuple[str, int, List[str]]:
        """Combine rule-based and AI threat assessments."""
        
        # Start with rule-based assessment
        base_score = security_event.threat_score
        base_indicators = list(security_event.threat_indicators.keys())
        
        # Enhance with AI analysis if available
        if ai_analysis:
            # Weight AI confidence into final score
            ai_weight = ai_analysis.confidence_score
            ai_score_adjustment = 0
            
            if ai_analysis.risk_level == "critical":
                ai_score_adjustment = 30
            elif ai_analysis.risk_level == "high":
                ai_score_adjustment = 20
            elif ai_analysis.risk_level == "medium":
                ai_score_adjustment = 10
            
            # Apply weighted adjustment
            final_score = int(base_score + (ai_score_adjustment * ai_weight))
            final_score = min(100, max(0, final_score))  # Clamp to 0-100
            
            # Combine indicators
            combined_indicators = base_indicators + ai_analysis.threat_indicators
            combined_indicators = list(dict.fromkeys(combined_indicators))  # Remove duplicates
        else:
            final_score = base_score
            combined_indicators = base_indicators
        
        # Determine final threat level
        if final_score >= 80:
            threat_level = "critical"
        elif final_score >= 60:
            threat_level = "high"
        elif final_score >= 30:
            threat_level = "medium"
        else:
            threat_level = "low"
        
        return threat_level, final_score, combined_indicators
    
    async def _create_security_incident(
        self,
        security_event: SecurityEvent,
        ai_analysis: Optional[Any],
        threat_level: str,
        risk_score: int
    ) -> str:
        """Create security incident record."""
        try:
            incident_id = str(uuid.uuid4())
            
            # Log security incident
            await self.audit_logger.log_security_event(
                event_type="security_incident_created",
                severity=AuditEventSeverity.HIGH,
                user_id=security_event.user_id,
                session_id=security_event.session_id,
                ip_address=security_event.ip_address,
                threat_indicators=security_event.threat_indicators,
                metadata={
                    "incident_id": incident_id,
                    "original_event_id": security_event.event_id,
                    "threat_level": threat_level,
                    "risk_score": risk_score,
                    "ai_analysis": asdict(ai_analysis) if ai_analysis else None
                }
            )
            
            logger.warning(
                f"Security incident created: {incident_id} "
                f"(threat_level={threat_level}, risk_score={risk_score})"
            )
            
            return incident_id
            
        except Exception as e:
            logger.error(f"Error creating security incident: {e}")
            return "incident_creation_error"
    
    async def _execute_response_actions(
        self,
        actions: List[str],
        security_event: SecurityEvent,
        threat_level: str
    ):
        """Execute automated response actions."""
        try:
            for action in actions:
                try:
                    if action == "rate_limit_ip":
                        await self._apply_rate_limit(security_event.ip_address)
                    elif action == "progressive_delay_applied":
                        await self._apply_progressive_delay(security_event.ip_address)
                    elif action == "enhanced_verification_required":
                        await self._flag_for_enhanced_verification(security_event.user_id)
                    elif action == "security_alert_sent":
                        await self._send_security_alert(security_event, threat_level)
                    # Add more response actions as needed
                    
                except Exception as action_error:
                    logger.error(f"Error executing response action '{action}': {action_error}")
            
            logger.info(f"Executed {len(actions)} response actions for event {security_event.event_id}")
            
        except Exception as e:
            logger.error(f"Error executing response actions: {e}")
    
    # Additional helper methods would be implemented here...
    # These are placeholder implementations for the response actions
    
    async def _apply_rate_limit(self, ip_address: str):
        """Apply rate limiting to IP address."""
        logger.info(f"Rate limit applied to {ip_address}")
    
    async def _apply_progressive_delay(self, ip_address: str):
        """Apply progressive delay to IP address."""
        logger.info(f"Progressive delay applied to {ip_address}")
    
    async def _flag_for_enhanced_verification(self, user_id: Optional[str]):
        """Flag user for enhanced verification."""
        if user_id:
            logger.info(f"Enhanced verification flagged for user {user_id}")
    
    async def _send_security_alert(self, security_event: SecurityEvent, threat_level: str):
        """Send security alert."""
        logger.warning(f"Security alert sent for event {security_event.event_id} (level: {threat_level})")
    
    async def _analyze_password_reset_pattern(
        self,
        email: str,
        ip_address: str,
        user_agent: str
    ) -> Dict[str, bool]:
        """Analyze password reset patterns for abuse."""
        # This would implement actual pattern analysis
        return {
            "excessive_requests": False,
            "suspicious_timing": False,
            "ip_reputation_low": False
        }
    
    async def _create_password_reset_incident(
        self,
        email: str,
        ip_address: str,
        threat_level: str,
        threat_score: int,
        reset_pattern: Dict[str, Any]
    ) -> str:
        """Create password reset security incident."""
        incident_id = str(uuid.uuid4())
        
        await self.audit_logger.log_security_event(
            event_type="password_reset_abuse_incident",
            severity=AuditEventSeverity.HIGH,
            ip_address=ip_address,
            metadata={
                "incident_id": incident_id,
                "email": email,
                "threat_level": threat_level,
                "threat_score": threat_score,
                "reset_pattern": reset_pattern
            }
        )
        
        return incident_id


# Global instance for use across the application
threat_monitoring_service = ThreatMonitoringService()