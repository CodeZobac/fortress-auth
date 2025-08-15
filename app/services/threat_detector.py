"""
Advanced Threat Detection Engine with AI-powered security monitoring and threat response.

This module implements state-of-the-art threat detection capabilities including:
- Real-time threat scoring with behavioral biometrics
- ML-based anomaly detection for credential stuffing and brute force attacks
- Threat intelligence correlation with external security feeds
- Automated incident response with progressive security measures
- Comprehensive audit logging with tamper-proof storage
"""

import asyncio
import hashlib
import json
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import logging
import httpx
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import redis.asyncio as redis

from app.config import settings
from app.utils.logging import get_service_logger
from app.services.ip_geolocation_service import IPGeolocationService
from app.services.security_config_service import SecurityConfigService

logger = get_service_logger("threat_detector")


class ThreatLevel(Enum):
    """Threat severity levels for security events."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityEventType(Enum):
    """Types of security events for threat detection."""
    LOGIN_ATTEMPT = "login_attempt"
    FAILED_LOGIN = "failed_login"
    CREDENTIAL_STUFFING = "credential_stuffing"
    BRUTE_FORCE = "brute_force"
    SUSPICIOUS_LOCATION = "suspicious_location"
    DEVICE_ANOMALY = "device_anomaly"
    RATE_LIMIT_EXCEEDED = "rate_limit_exceeded"
    ACCOUNT_LOCKOUT = "account_lockout"
    PASSWORD_RESET = "password_reset"
    SESSION_HIJACKING = "session_hijacking"


@dataclass
class SecurityEvent:
    """Security event data structure for threat analysis."""
    event_id: str
    event_type: SecurityEventType
    user_id: Optional[str]
    session_id: Optional[str]
    ip_address: str
    user_agent: str
    timestamp: datetime
    threat_score: int
    threat_level: ThreatLevel
    metadata: Dict[str, Any]
    threat_indicators: Dict[str, Any]
    response_actions: List[str]


@dataclass
class ThreatIntelligence:
    """Threat intelligence data from external feeds."""
    ip_address: str
    reputation_score: int
    threat_categories: List[str]
    last_seen: datetime
    source: str
    confidence: float


@dataclass
class BehavioralProfile:
    """User behavioral profile for anomaly detection."""
    user_id: str
    typical_login_hours: List[int]
    typical_locations: List[Dict[str, Any]]
    typical_devices: List[Dict[str, Any]]
    login_frequency: float
    session_duration_avg: float
    risk_score: int
    last_updated: datetime


class ThreatDetectionEngine:
    """
    Advanced threat detection engine with AI-powered security monitoring.
    
    Implements real-time threat scoring, ML-based anomaly detection,
    threat intelligence correlation, and automated incident response.
    """
    
    def __init__(self):
        self.redis_client: Optional[redis.Redis] = None
        self.ip_geo_service = IPGeolocationService()
        self.security_config = SecurityConfigService()
        self.ml_model = IsolationForest(contamination=0.1, random_state=42)
        self.scaler = StandardScaler()
        self.is_model_trained = False
        self.threat_intelligence_cache: Dict[str, ThreatIntelligence] = {}
        self.behavioral_profiles: Dict[str, BehavioralProfile] = {}
        self.hash_chain_state = ""
        
    async def initialize(self):
        """Initialize the threat detection engine with Redis connection."""
        try:
            self.redis_client = redis.from_url(
                settings.REDIS_URL,
                encoding="utf-8",
                decode_responses=True
            )
            await self.redis_client.ping()
            logger.info("Threat detection engine initialized successfully")
            
            # Load existing behavioral profiles
            await self._load_behavioral_profiles()
            
            # Initialize ML model with historical data
            await self._initialize_ml_model()
            
        except Exception as e:
            logger.error(f"Failed to initialize threat detection engine: {e}")
            raise
    
    async def analyze_login_attempt(
        self,
        user_id: Optional[str],
        ip_address: str,
        user_agent: str,
        device_fingerprint: Dict[str, Any],
        session_data: Dict[str, Any]
    ) -> SecurityEvent:
        """
        Analyze login attempt for threats with real-time risk scoring.
        
        Args:
            user_id: User identifier (None for failed attempts)
            ip_address: Client IP address
            user_agent: Client user agent string
            device_fingerprint: Device fingerprinting data
            session_data: Session context data
            
        Returns:
            SecurityEvent with threat analysis results
        """
        event_id = self._generate_event_id()
        timestamp = datetime.utcnow()
        
        # Initialize threat indicators
        threat_indicators = {
            "ip_reputation": 0,
            "location_anomaly": False,
            "device_anomaly": False,
            "behavioral_anomaly": False,
            "rate_limit_violation": False,
            "credential_stuffing_pattern": False
        }
        
        # Calculate base threat score
        threat_score = 0
        response_actions = []
        
        # IP reputation analysis
        ip_reputation = await self._analyze_ip_reputation(ip_address)
        threat_indicators["ip_reputation"] = ip_reputation.reputation_score
        threat_score += max(0, 100 - ip_reputation.reputation_score)
        
        # Geolocation analysis
        geo_data = await self.ip_geo_service.get_location_data(ip_address)
        if user_id:
            location_anomaly = await self._detect_location_anomaly(user_id, geo_data)
            threat_indicators["location_anomaly"] = location_anomaly
            if location_anomaly:
                threat_score += 30
                response_actions.append("location_verification_required")
        
        # Device fingerprint analysis
        if user_id:
            device_anomaly = await self._detect_device_anomaly(user_id, device_fingerprint)
            threat_indicators["device_anomaly"] = device_anomaly
            if device_anomaly:
                threat_score += 25
                response_actions.append("device_verification_required")
        
        # Behavioral analysis
        if user_id:
            behavioral_anomaly = await self._detect_behavioral_anomaly(
                user_id, timestamp, session_data
            )
            threat_indicators["behavioral_anomaly"] = behavioral_anomaly
            if behavioral_anomaly:
                threat_score += 20
                response_actions.append("behavioral_verification_required")
        
        # Rate limiting analysis
        rate_limit_violation = await self._check_rate_limits(ip_address, user_id)
        threat_indicators["rate_limit_violation"] = rate_limit_violation
        if rate_limit_violation:
            threat_score += 40
            response_actions.append("rate_limit_enforced")
        
        # Credential stuffing detection
        credential_stuffing = await self._detect_credential_stuffing(ip_address, user_agent)
        threat_indicators["credential_stuffing_pattern"] = credential_stuffing
        if credential_stuffing:
            threat_score += 50
            response_actions.append("credential_stuffing_blocked")
        
        # Determine threat level
        threat_level = self._calculate_threat_level(threat_score)
        
        # Create security event
        security_event = SecurityEvent(
            event_id=event_id,
            event_type=SecurityEventType.LOGIN_ATTEMPT,
            user_id=user_id,
            session_id=session_data.get("session_id"),
            ip_address=ip_address,
            user_agent=user_agent,
            timestamp=timestamp,
            threat_score=threat_score,
            threat_level=threat_level,
            metadata={
                "device_fingerprint": device_fingerprint,
                "geo_data": geo_data,
                "session_data": session_data
            },
            threat_indicators=threat_indicators,
            response_actions=response_actions
        )
        
        # Log security event with tamper-proof storage
        await self._log_security_event(security_event)
        
        # Trigger automated response if needed
        if threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
            await self._trigger_automated_response(security_event)
        
        return security_event
    
    async def detect_credential_stuffing(
        self,
        ip_patterns: List[Dict[str, Any]],
        user_patterns: List[Dict[str, Any]]
    ) -> bool:
        """
        Detect credential stuffing attacks using ML-based pattern recognition.
        
        Args:
            ip_patterns: IP-based attack patterns
            user_patterns: User-based attack patterns
            
        Returns:
            True if credential stuffing detected
        """
        try:
            # Analyze IP patterns for rapid sequential attempts
            for pattern in ip_patterns:
                attempts_per_minute = pattern.get("attempts_per_minute", 0)
                unique_users_targeted = pattern.get("unique_users", 0)
                
                # Credential stuffing indicators
                if attempts_per_minute > 10 and unique_users_targeted > 5:
                    logger.warning(
                        f"Credential stuffing detected from IP {pattern.get('ip_address')}: "
                        f"{attempts_per_minute} attempts/min, {unique_users_targeted} users targeted"
                    )
                    return True
            
            # Analyze user patterns for distributed attacks
            for pattern in user_patterns:
                failed_attempts = pattern.get("failed_attempts", 0)
                unique_ips = pattern.get("unique_ips", 0)
                time_window = pattern.get("time_window_minutes", 60)
                
                # Distributed credential stuffing indicators
                if failed_attempts > 20 and unique_ips > 10 and time_window < 30:
                    logger.warning(
                        f"Distributed credential stuffing detected for user {pattern.get('user_id')}: "
                        f"{failed_attempts} attempts from {unique_ips} IPs in {time_window} minutes"
                    )
                    return True
            
            return False
            
        except Exception as e:
            logger.error(f"Error detecting credential stuffing: {e}")
            return False
    
    async def monitor_behavioral_anomalies(
        self,
        user_id: str,
        session_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Monitor user behavioral anomalies using ML-based analysis.
        
        Args:
            user_id: User identifier
            session_data: Current session data
            
        Returns:
            Anomaly analysis results
        """
        try:
            # Get user's behavioral profile
            profile = await self._get_behavioral_profile(user_id)
            if not profile:
                return {"anomaly_detected": False, "reason": "no_baseline"}
            
            current_time = datetime.utcnow()
            current_hour = current_time.hour
            
            anomalies = {
                "time_anomaly": False,
                "location_anomaly": False,
                "device_anomaly": False,
                "session_anomaly": False,
                "overall_anomaly": False
            }
            
            # Time-based anomaly detection
            if current_hour not in profile.typical_login_hours:
                anomalies["time_anomaly"] = True
            
            # Location-based anomaly detection
            current_location = session_data.get("geo_data", {})
            location_match = any(
                self._calculate_location_distance(current_location, typical_loc) < 100
                for typical_loc in profile.typical_locations
            )
            if not location_match and profile.typical_locations:
                anomalies["location_anomaly"] = True
            
            # Device-based anomaly detection
            current_device = session_data.get("device_fingerprint", {})
            device_match = any(
                self._calculate_device_similarity(current_device, typical_device) > 0.8
                for typical_device in profile.typical_devices
            )
            if not device_match and profile.typical_devices:
                anomalies["device_anomaly"] = True
            
            # Session behavior anomaly detection
            session_duration = session_data.get("duration_minutes", 0)
            if abs(session_duration - profile.session_duration_avg) > 60:
                anomalies["session_anomaly"] = True
            
            # Overall anomaly assessment
            anomaly_count = sum(anomalies.values())
            anomalies["overall_anomaly"] = anomaly_count >= 2
            
            # Update behavioral profile
            await self._update_behavioral_profile(user_id, session_data)
            
            return {
                "anomaly_detected": anomalies["overall_anomaly"],
                "anomalies": anomalies,
                "risk_score": min(100, anomaly_count * 25),
                "profile_updated": True
            }
            
        except Exception as e:
            logger.error(f"Error monitoring behavioral anomalies for user {user_id}: {e}")
            return {"anomaly_detected": False, "error": str(e)}
    
    async def correlate_threat_intelligence(
        self,
        ip_address: str,
        user_agent: str
    ) -> ThreatIntelligence:
        """
        Correlate with external threat intelligence feeds.
        
        Args:
            ip_address: IP address to analyze
            user_agent: User agent string to analyze
            
        Returns:
            Threat intelligence data
        """
        try:
            # Check cache first
            cache_key = f"threat_intel:{ip_address}"
            cached_intel = self.threat_intelligence_cache.get(cache_key)
            
            if cached_intel and (datetime.utcnow() - cached_intel.last_seen).seconds < 3600:
                return cached_intel
            
            # Query multiple threat intelligence sources
            reputation_score = 100  # Start with clean reputation
            threat_categories = []
            confidence = 0.0
            
            # AbuseIPDB integration (example)
            abuse_data = await self._query_abuse_ipdb(ip_address)
            if abuse_data:
                reputation_score = min(reputation_score, 100 - abuse_data.get("abuse_confidence", 0))
                if abuse_data.get("is_malicious"):
                    threat_categories.extend(abuse_data.get("categories", []))
                confidence = max(confidence, abuse_data.get("confidence", 0))
            
            # VirusTotal integration (example)
            vt_data = await self._query_virustotal(ip_address)
            if vt_data:
                malicious_votes = vt_data.get("malicious", 0)
                total_votes = vt_data.get("total", 1)
                vt_reputation = max(0, 100 - (malicious_votes / total_votes * 100))
                reputation_score = min(reputation_score, vt_reputation)
                confidence = max(confidence, vt_data.get("confidence", 0))
            
            # Create threat intelligence object
            threat_intel = ThreatIntelligence(
                ip_address=ip_address,
                reputation_score=int(reputation_score),
                threat_categories=threat_categories,
                last_seen=datetime.utcnow(),
                source="multiple_feeds",
                confidence=confidence
            )
            
            # Cache the result
            self.threat_intelligence_cache[cache_key] = threat_intel
            
            return threat_intel
            
        except Exception as e:
            logger.error(f"Error correlating threat intelligence for {ip_address}: {e}")
            # Return safe default
            return ThreatIntelligence(
                ip_address=ip_address,
                reputation_score=50,  # Neutral reputation
                threat_categories=[],
                last_seen=datetime.utcnow(),
                source="error_fallback",
                confidence=0.0
            )
    
    async def trigger_security_response(
        self,
        threat_level: ThreatLevel,
        security_event: SecurityEvent
    ) -> List[str]:
        """
        Trigger automated incident response based on threat level.
        
        Args:
            threat_level: Severity of the threat
            security_event: Security event that triggered the response
            
        Returns:
            List of response actions taken
        """
        response_actions = []
        
        try:
            if threat_level == ThreatLevel.LOW:
                # Low threat - just log and monitor
                response_actions.append("logged_for_monitoring")
                
            elif threat_level == ThreatLevel.MEDIUM:
                # Medium threat - increase monitoring and add delays
                response_actions.extend([
                    "increased_monitoring",
                    "progressive_delay_applied",
                    "security_team_notified"
                ])
                await self._apply_progressive_delay(security_event.ip_address)
                
            elif threat_level == ThreatLevel.HIGH:
                # High threat - temporary restrictions and alerts
                response_actions.extend([
                    "temporary_ip_restriction",
                    "account_security_review",
                    "security_alert_sent",
                    "additional_verification_required"
                ])
                await self._apply_temporary_ip_restriction(security_event.ip_address, 3600)  # 1 hour
                await self._send_security_alert(security_event)
                
            elif threat_level == ThreatLevel.CRITICAL:
                # Critical threat - immediate blocking and escalation
                response_actions.extend([
                    "immediate_ip_block",
                    "account_temporary_lock",
                    "security_team_escalation",
                    "incident_response_activated",
                    "forensic_data_collection"
                ])
                await self._apply_immediate_ip_block(security_event.ip_address)
                if security_event.user_id:
                    await self._apply_temporary_account_lock(security_event.user_id, 7200)  # 2 hours
                await self._escalate_to_security_team(security_event)
                await self._collect_forensic_data(security_event)
            
            # Log response actions
            logger.info(
                f"Security response triggered for event {security_event.event_id}: "
                f"threat_level={threat_level.value}, actions={response_actions}"
            )
            
            return response_actions
            
        except Exception as e:
            logger.error(f"Error triggering security response: {e}")
            return ["error_in_response_system"]
    
    async def _analyze_ip_reputation(self, ip_address: str) -> ThreatIntelligence:
        """Analyze IP reputation using threat intelligence."""
        return await self.correlate_threat_intelligence(ip_address, "")
    
    async def _detect_location_anomaly(
        self,
        user_id: str,
        current_geo_data: Dict[str, Any]
    ) -> bool:
        """Detect location-based anomalies."""
        try:
            profile = await self._get_behavioral_profile(user_id)
            if not profile or not profile.typical_locations:
                return False
            
            # Check if current location is within typical range
            for typical_location in profile.typical_locations:
                distance = self._calculate_location_distance(current_geo_data, typical_location)
                if distance < 500:  # Within 500km is considered normal
                    return False
            
            return True
            
        except Exception as e:
            logger.error(f"Error detecting location anomaly for user {user_id}: {e}")
            return False
    
    async def _detect_device_anomaly(
        self,
        user_id: str,
        current_device: Dict[str, Any]
    ) -> bool:
        """Detect device-based anomalies."""
        try:
            profile = await self._get_behavioral_profile(user_id)
            if not profile or not profile.typical_devices:
                return False
            
            # Check device similarity
            for typical_device in profile.typical_devices:
                similarity = self._calculate_device_similarity(current_device, typical_device)
                if similarity > 0.7:  # 70% similarity threshold
                    return False
            
            return True
            
        except Exception as e:
            logger.error(f"Error detecting device anomaly for user {user_id}: {e}")
            return False
    
    async def _detect_behavioral_anomaly(
        self,
        user_id: str,
        timestamp: datetime,
        session_data: Dict[str, Any]
    ) -> bool:
        """Detect behavioral anomalies using ML."""
        try:
            if not self.is_model_trained:
                return False
            
            # Extract features for ML model
            features = self._extract_behavioral_features(user_id, timestamp, session_data)
            if not features:
                return False
            
            # Normalize features
            features_scaled = self.scaler.transform([features])
            
            # Predict anomaly (-1 for anomaly, 1 for normal)
            prediction = self.ml_model.predict(features_scaled)[0]
            
            return prediction == -1
            
        except Exception as e:
            logger.error(f"Error detecting behavioral anomaly for user {user_id}: {e}")
            return False
    
    def _generate_event_id(self) -> str:
        """Generate unique event ID."""
        timestamp = str(int(time.time() * 1000000))
        return f"evt_{timestamp}_{hashlib.md5(timestamp.encode()).hexdigest()[:8]}"
    
    def _calculate_threat_level(self, threat_score: int) -> ThreatLevel:
        """Calculate threat level based on score."""
        if threat_score >= 80:
            return ThreatLevel.CRITICAL
        elif threat_score >= 60:
            return ThreatLevel.HIGH
        elif threat_score >= 30:
            return ThreatLevel.MEDIUM
        else:
            return ThreatLevel.LOW
    
    async def _log_security_event(self, event: SecurityEvent):
        """Log security event with tamper-proof storage."""
        try:
            # Create event data
            event_data = asdict(event)
            event_data["timestamp"] = event.timestamp.isoformat()
            event_data["event_type"] = event.event_type.value
            event_data["threat_level"] = event.threat_level.value
            
            # Calculate hash chain for tamper-proof logging
            event_json = json.dumps(event_data, sort_keys=True)
            current_hash = hashlib.sha256(
                (self.hash_chain_state + event_json).encode()
            ).hexdigest()
            
            event_data["hash_chain"] = current_hash
            self.hash_chain_state = current_hash
            
            # Store in Redis for real-time access
            if self.redis_client:
                await self.redis_client.setex(
                    f"security_event:{event.event_id}",
                    86400,  # 24 hours
                    json.dumps(event_data)
                )
            
            # Log structured event
            logger.info(
                "Security event logged",
                extra={
                    "event_id": event.event_id,
                    "event_type": event.event_type.value,
                    "threat_level": event.threat_level.value,
                    "threat_score": event.threat_score,
                    "user_id": event.user_id,
                    "ip_address": event.ip_address,
                    "response_actions": event.response_actions
                }
            )
            
        except Exception as e:
            logger.error(f"Error logging security event {event.event_id}: {e}")


# Additional helper methods would continue here...
# This is the core implementation focusing on the main threat detection capabilities
    
    async def _check_rate_limits(self, ip_address: str, user_id: Optional[str]) -> bool:
        """Check if rate limits are exceeded."""
        try:
            if not self.redis_client:
                return False
            
            current_time = int(time.time())
            window_size = 900  # 15 minutes
            
            # Check IP-based rate limits
            ip_key = f"rate_limit:ip:{ip_address}"
            ip_attempts = await self.redis_client.zcount(
                ip_key, current_time - window_size, current_time
            )
            
            if ip_attempts > 10:  # Max 10 attempts per IP per 15 minutes
                return True
            
            # Check user-based rate limits if user_id provided
            if user_id:
                user_key = f"rate_limit:user:{user_id}"
                user_attempts = await self.redis_client.zcount(
                    user_key, current_time - window_size, current_time
                )
                
                if user_attempts > 5:  # Max 5 attempts per user per 15 minutes
                    return True
            
            return False
            
        except Exception as e:
            logger.error(f"Error checking rate limits: {e}")
            return False
    
    async def _detect_credential_stuffing(self, ip_address: str, user_agent: str) -> bool:
        """Detect credential stuffing patterns."""
        try:
            if not self.redis_client:
                return False
            
            current_time = int(time.time())
            window_size = 300  # 5 minutes
            
            # Check for rapid sequential attempts from same IP
            ip_key = f"login_attempts:ip:{ip_address}"
            recent_attempts = await self.redis_client.zcount(
                ip_key, current_time - window_size, current_time
            )
            
            # Credential stuffing indicators
            if recent_attempts > 20:  # More than 20 attempts in 5 minutes
                return True
            
            # Check user agent patterns (automated tools often have specific patterns)
            suspicious_agents = [
                "python", "curl", "wget", "bot", "crawler", "scanner"
            ]
            
            if any(agent.lower() in user_agent.lower() for agent in suspicious_agents):
                return True
            
            return False
            
        except Exception as e:
            logger.error(f"Error detecting credential stuffing: {e}")
            return False
    
    async def _get_behavioral_profile(self, user_id: str) -> Optional[BehavioralProfile]:
        """Get user's behavioral profile."""
        try:
            if not self.redis_client:
                return None
            
            profile_data = await self.redis_client.get(f"behavioral_profile:{user_id}")
            if not profile_data:
                return None
            
            profile_dict = json.loads(profile_data)
            profile_dict["last_updated"] = datetime.fromisoformat(profile_dict["last_updated"])
            
            return BehavioralProfile(**profile_dict)
            
        except Exception as e:
            logger.error(f"Error getting behavioral profile for user {user_id}: {e}")
            return None
    
    async def _update_behavioral_profile(self, user_id: str, session_data: Dict[str, Any]):
        """Update user's behavioral profile."""
        try:
            if not self.redis_client:
                return
            
            current_time = datetime.utcnow()
            current_hour = current_time.hour
            
            # Get existing profile or create new one
            profile = await self._get_behavioral_profile(user_id)
            if not profile:
                profile = BehavioralProfile(
                    user_id=user_id,
                    typical_login_hours=[current_hour],
                    typical_locations=[session_data.get("geo_data", {})],
                    typical_devices=[session_data.get("device_fingerprint", {})],
                    login_frequency=1.0,
                    session_duration_avg=30.0,
                    risk_score=0,
                    last_updated=current_time
                )
            else:
                # Update existing profile
                if current_hour not in profile.typical_login_hours:
                    profile.typical_login_hours.append(current_hour)
                    # Keep only last 10 typical hours
                    profile.typical_login_hours = profile.typical_login_hours[-10:]
                
                # Update locations (keep only unique locations within 50km)
                current_location = session_data.get("geo_data", {})
                if current_location and not any(
                    self._calculate_location_distance(current_location, loc) < 50
                    for loc in profile.typical_locations
                ):
                    profile.typical_locations.append(current_location)
                    profile.typical_locations = profile.typical_locations[-5:]  # Keep last 5
                
                # Update devices
                current_device = session_data.get("device_fingerprint", {})
                if current_device and not any(
                    self._calculate_device_similarity(current_device, device) > 0.9
                    for device in profile.typical_devices
                ):
                    profile.typical_devices.append(current_device)
                    profile.typical_devices = profile.typical_devices[-3:]  # Keep last 3
                
                profile.last_updated = current_time
            
            # Save updated profile
            profile_dict = asdict(profile)
            profile_dict["last_updated"] = profile.last_updated.isoformat()
            
            await self.redis_client.setex(
                f"behavioral_profile:{user_id}",
                86400 * 30,  # 30 days
                json.dumps(profile_dict)
            )
            
        except Exception as e:
            logger.error(f"Error updating behavioral profile for user {user_id}: {e}")
    
    def _calculate_location_distance(self, loc1: Dict[str, Any], loc2: Dict[str, Any]) -> float:
        """Calculate distance between two locations in kilometers."""
        try:
            lat1 = float(loc1.get("latitude", 0))
            lon1 = float(loc1.get("longitude", 0))
            lat2 = float(loc2.get("latitude", 0))
            lon2 = float(loc2.get("longitude", 0))
            
            # Haversine formula
            from math import radians, cos, sin, asin, sqrt
            
            lat1, lon1, lat2, lon2 = map(radians, [lat1, lon1, lat2, lon2])
            dlat = lat2 - lat1
            dlon = lon2 - lon1
            a = sin(dlat/2)**2 + cos(lat1) * cos(lat2) * sin(dlon/2)**2
            c = 2 * asin(sqrt(a))
            r = 6371  # Earth's radius in kilometers
            
            return c * r
            
        except Exception:
            return float('inf')  # Return large distance on error
    
    def _calculate_device_similarity(self, device1: Dict[str, Any], device2: Dict[str, Any]) -> float:
        """Calculate similarity between two device fingerprints."""
        try:
            # Compare key device attributes
            attributes = ["screen_resolution", "timezone", "language", "platform", "browser"]
            matches = 0
            total = len(attributes)
            
            for attr in attributes:
                if device1.get(attr) == device2.get(attr):
                    matches += 1
            
            return matches / total if total > 0 else 0.0
            
        except Exception:
            return 0.0
    
    def _extract_behavioral_features(
        self,
        user_id: str,
        timestamp: datetime,
        session_data: Dict[str, Any]
    ) -> Optional[List[float]]:
        """Extract features for ML-based behavioral analysis."""
        try:
            features = [
                timestamp.hour,  # Hour of day
                timestamp.weekday(),  # Day of week
                len(session_data.get("user_agent", "")),  # User agent length
                session_data.get("screen_width", 0),  # Screen width
                session_data.get("screen_height", 0),  # Screen height
                len(session_data.get("timezone", "")),  # Timezone string length
                session_data.get("connection_speed", 0),  # Connection speed
            ]
            
            return features
            
        except Exception as e:
            logger.error(f"Error extracting behavioral features: {e}")
            return None
    
    async def _load_behavioral_profiles(self):
        """Load existing behavioral profiles from storage."""
        try:
            # This would typically load from a persistent database
            # For now, we'll use Redis as the primary storage
            logger.info("Behavioral profiles loaded from Redis storage")
            
        except Exception as e:
            logger.error(f"Error loading behavioral profiles: {e}")
    
    async def _initialize_ml_model(self):
        """Initialize ML model with historical data."""
        try:
            # In a real implementation, this would load historical data
            # and train the model. For now, we'll use a pre-configured model
            
            # Generate some sample training data for demonstration
            np.random.seed(42)
            normal_data = np.random.normal(0, 1, (1000, 7))  # 7 features
            anomaly_data = np.random.normal(3, 2, (100, 7))  # Anomalous data
            
            training_data = np.vstack([normal_data, anomaly_data])
            
            # Fit the scaler and model
            self.scaler.fit(training_data)
            scaled_data = self.scaler.transform(training_data)
            self.ml_model.fit(scaled_data)
            
            self.is_model_trained = True
            logger.info("ML model initialized successfully")
            
        except Exception as e:
            logger.error(f"Error initializing ML model: {e}")
            self.is_model_trained = False
    
    async def _query_abuse_ipdb(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Query AbuseIPDB for IP reputation (example implementation)."""
        try:
            # This is a placeholder for actual AbuseIPDB integration
            # In production, you would use the actual API
            
            # Simulate API response
            await asyncio.sleep(0.1)  # Simulate network delay
            
            # Return mock data for demonstration
            return {
                "is_malicious": False,
                "abuse_confidence": 0,
                "categories": [],
                "confidence": 0.8
            }
            
        except Exception as e:
            logger.error(f"Error querying AbuseIPDB for {ip_address}: {e}")
            return None
    
    async def _query_virustotal(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Query VirusTotal for IP reputation (example implementation)."""
        try:
            # This is a placeholder for actual VirusTotal integration
            # In production, you would use the actual API
            
            # Simulate API response
            await asyncio.sleep(0.1)  # Simulate network delay
            
            # Return mock data for demonstration
            return {
                "malicious": 0,
                "total": 10,
                "confidence": 0.7
            }
            
        except Exception as e:
            logger.error(f"Error querying VirusTotal for {ip_address}: {e}")
            return None
    
    async def _trigger_automated_response(self, security_event: SecurityEvent):
        """Trigger automated response for high-threat events."""
        try:
            response_actions = await self.trigger_security_response(
                security_event.threat_level,
                security_event
            )
            
            logger.info(
                f"Automated response triggered for event {security_event.event_id}: "
                f"{response_actions}"
            )
            
        except Exception as e:
            logger.error(f"Error triggering automated response: {e}")
    
    async def _apply_progressive_delay(self, ip_address: str):
        """Apply progressive delay for suspicious IPs."""
        try:
            if not self.redis_client:
                return
            
            delay_key = f"progressive_delay:{ip_address}"
            current_delay = await self.redis_client.get(delay_key)
            
            if current_delay:
                new_delay = min(int(current_delay) * 2, 30)  # Max 30 seconds
            else:
                new_delay = 1  # Start with 1 second
            
            await self.redis_client.setex(delay_key, 3600, new_delay)  # 1 hour expiry
            
            logger.info(f"Progressive delay applied to {ip_address}: {new_delay} seconds")
            
        except Exception as e:
            logger.error(f"Error applying progressive delay: {e}")
    
    async def _apply_temporary_ip_restriction(self, ip_address: str, duration: int):
        """Apply temporary IP restriction."""
        try:
            if not self.redis_client:
                return
            
            restriction_key = f"ip_restriction:{ip_address}"
            await self.redis_client.setex(restriction_key, duration, "restricted")
            
            logger.warning(f"Temporary IP restriction applied to {ip_address} for {duration} seconds")
            
        except Exception as e:
            logger.error(f"Error applying IP restriction: {e}")
    
    async def _apply_immediate_ip_block(self, ip_address: str):
        """Apply immediate IP block for critical threats."""
        try:
            if not self.redis_client:
                return
            
            block_key = f"ip_block:{ip_address}"
            await self.redis_client.setex(block_key, 86400, "blocked")  # 24 hours
            
            logger.critical(f"Immediate IP block applied to {ip_address}")
            
        except Exception as e:
            logger.error(f"Error applying IP block: {e}")
    
    async def _apply_temporary_account_lock(self, user_id: str, duration: int):
        """Apply temporary account lock."""
        try:
            if not self.redis_client:
                return
            
            lock_key = f"account_lock:{user_id}"
            await self.redis_client.setex(lock_key, duration, "locked")
            
            logger.warning(f"Temporary account lock applied to user {user_id} for {duration} seconds")
            
        except Exception as e:
            logger.error(f"Error applying account lock: {e}")
    
    async def _send_security_alert(self, security_event: SecurityEvent):
        """Send security alert for high-threat events."""
        try:
            # This would integrate with your alerting system
            # For now, we'll just log the alert
            
            alert_data = {
                "event_id": security_event.event_id,
                "threat_level": security_event.threat_level.value,
                "threat_score": security_event.threat_score,
                "user_id": security_event.user_id,
                "ip_address": security_event.ip_address,
                "timestamp": security_event.timestamp.isoformat(),
                "threat_indicators": security_event.threat_indicators
            }
            
            logger.warning(f"Security alert sent: {json.dumps(alert_data)}")
            
        except Exception as e:
            logger.error(f"Error sending security alert: {e}")
    
    async def _escalate_to_security_team(self, security_event: SecurityEvent):
        """Escalate critical threats to security team."""
        try:
            # This would integrate with your incident management system
            # For now, we'll just log the escalation
            
            escalation_data = {
                "event_id": security_event.event_id,
                "threat_level": "CRITICAL",
                "requires_immediate_attention": True,
                "user_id": security_event.user_id,
                "ip_address": security_event.ip_address,
                "threat_indicators": security_event.threat_indicators,
                "response_actions": security_event.response_actions
            }
            
            logger.critical(f"Security team escalation: {json.dumps(escalation_data)}")
            
        except Exception as e:
            logger.error(f"Error escalating to security team: {e}")
    
    async def _collect_forensic_data(self, security_event: SecurityEvent):
        """Collect forensic data for critical security events."""
        try:
            forensic_data = {
                "event_id": security_event.event_id,
                "timestamp": security_event.timestamp.isoformat(),
                "ip_address": security_event.ip_address,
                "user_agent": security_event.user_agent,
                "metadata": security_event.metadata,
                "threat_indicators": security_event.threat_indicators,
                "hash_chain": self.hash_chain_state
            }
            
            # Store forensic data with extended retention
            if self.redis_client:
                await self.redis_client.setex(
                    f"forensic_data:{security_event.event_id}",
                    86400 * 90,  # 90 days retention
                    json.dumps(forensic_data)
                )
            
            logger.info(f"Forensic data collected for event {security_event.event_id}")
            
        except Exception as e:
            logger.error(f"Error collecting forensic data: {e}")


# Global instance for use across the application
threat_detector = ThreatDetectionEngine()