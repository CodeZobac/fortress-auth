"""
Device fingerprinting service for enhanced security.

This module implements device fingerprinting and behavioral analysis to detect
suspicious authentication attempts and provide security scoring.
"""

import hashlib
import json
import logging
from datetime import datetime
from datetime import timezone as dt_timezone
from typing import Dict, Any, Optional, List
from dataclasses import dataclass
import ipaddress
import re

logger = logging.getLogger(__name__)


@dataclass
class DeviceFingerprint:
    """Device fingerprint data structure."""
    fingerprint_id: str
    user_agent: str
    screen_resolution: Optional[str]
    timezone: Optional[str]
    language: Optional[str]
    platform: Optional[str]
    canvas_fingerprint: Optional[str]
    webgl_fingerprint: Optional[str]
    audio_fingerprint: Optional[str]
    created_at: datetime
    risk_score: int  # 0-100


@dataclass
class BehavioralAnalysis:
    """Behavioral analysis result."""
    typing_pattern_score: int  # 0-100
    mouse_movement_score: int  # 0-100
    interaction_timing_score: int  # 0-100
    overall_behavior_score: int  # 0-100
    anomaly_flags: List[str]


class DeviceFingerprintingError(Exception):
    """Base exception for device fingerprinting operations."""
    pass


class DeviceFingerprintingService:
    """
    Device fingerprinting service for security analysis.
    
    Features:
    - Browser fingerprinting with multiple data points
    - Behavioral analysis of user interactions
    - Risk scoring based on device characteristics
    - Anomaly detection for suspicious patterns
    """
    
    def __init__(self):
        """Initialize the device fingerprinting service."""
        # Known bot user agents patterns
        self.bot_patterns = [
            r'bot', r'crawler', r'spider', r'scraper', r'headless',
            r'phantom', r'selenium', r'webdriver', r'automation'
        ]
        
        # Suspicious screen resolutions (common in automation)
        self.suspicious_resolutions = [
            '1024x768', '800x600', '1280x1024'  # Common automation resolutions
        ]
        
        # Risk scoring weights
        self.risk_weights = {
            'user_agent_risk': 0.25,
            'screen_resolution_risk': 0.15,
            'timezone_risk': 0.10,
            'canvas_risk': 0.20,
            'webgl_risk': 0.15,
            'behavioral_risk': 0.15
        }
        
        logger.info("DeviceFingerprintingService initialized")
    
    def generate_device_fingerprint(self, device_data: Dict[str, Any], 
                                  ip_address: str) -> DeviceFingerprint:
        """
        Generate a comprehensive device fingerprint.
        
        Args:
            device_data: Device information from client
            ip_address: Client IP address
            
        Returns:
            DeviceFingerprint object with risk assessment
            
        Raises:
            DeviceFingerprintingError: If fingerprinting fails
        """
        try:
            # Extract device information
            user_agent = device_data.get('userAgent', '')
            screen_resolution = device_data.get('screenResolution')
            timezone = device_data.get('timezone')
            language = device_data.get('language')
            platform = device_data.get('platform')
            canvas_fingerprint = device_data.get('canvasFingerprint')
            webgl_fingerprint = device_data.get('webglFingerprint')
            audio_fingerprint = device_data.get('audioFingerprint')
            
            # Generate unique fingerprint ID
            fingerprint_data = {
                'user_agent': user_agent,
                'screen_resolution': screen_resolution,
                'timezone': timezone,
                'language': language,
                'platform': platform,
                'canvas': canvas_fingerprint,
                'webgl': webgl_fingerprint,
                'audio': audio_fingerprint,
                'ip_subnet': self._get_ip_subnet(ip_address)
            }
            
            fingerprint_string = json.dumps(fingerprint_data, sort_keys=True)
            fingerprint_id = hashlib.sha256(fingerprint_string.encode()).hexdigest()[:16]
            
            # Calculate risk score
            risk_score = self._calculate_device_risk_score(device_data, ip_address)
            
            fingerprint = DeviceFingerprint(
                fingerprint_id=fingerprint_id,
                user_agent=user_agent,
                screen_resolution=screen_resolution,
                timezone=timezone,
                language=language,
                platform=platform,
                canvas_fingerprint=canvas_fingerprint,
                webgl_fingerprint=webgl_fingerprint,
                audio_fingerprint=audio_fingerprint,
                created_at=datetime.now(dt_timezone.utc),
                risk_score=risk_score
            )
            
            logger.debug(f"Generated device fingerprint {fingerprint_id} with risk score {risk_score}")
            return fingerprint
            
        except Exception as e:
            logger.error(f"Device fingerprinting failed: {e}")
            raise DeviceFingerprintingError(f"Fingerprinting failed: {e}")
    
    def analyze_behavioral_patterns(self, behavioral_data: Dict[str, Any]) -> BehavioralAnalysis:
        """
        Analyze user behavioral patterns for anomaly detection.
        
        Args:
            behavioral_data: Behavioral metrics from client
            
        Returns:
            BehavioralAnalysis with scoring and anomaly flags
            
        Raises:
            DeviceFingerprintingError: If analysis fails
        """
        try:
            anomaly_flags = []
            
            # Analyze typing patterns
            typing_score = self._analyze_typing_patterns(
                behavioral_data.get('typingPatterns', {}), anomaly_flags
            )
            
            # Analyze mouse movements
            mouse_score = self._analyze_mouse_patterns(
                behavioral_data.get('mousePatterns', {}), anomaly_flags
            )
            
            # Analyze interaction timing
            timing_score = self._analyze_interaction_timing(
                behavioral_data.get('interactionTiming', {}), anomaly_flags
            )
            
            # Calculate overall behavioral score
            overall_score = int((typing_score + mouse_score + timing_score) / 3)
            
            analysis = BehavioralAnalysis(
                typing_pattern_score=typing_score,
                mouse_movement_score=mouse_score,
                interaction_timing_score=timing_score,
                overall_behavior_score=overall_score,
                anomaly_flags=anomaly_flags
            )
            
            logger.debug(f"Behavioral analysis completed: score={overall_score}, anomalies={len(anomaly_flags)}")
            return analysis
            
        except Exception as e:
            logger.error(f"Behavioral analysis failed: {e}")
            raise DeviceFingerprintingError(f"Behavioral analysis failed: {e}")
    
    def _calculate_device_risk_score(self, device_data: Dict[str, Any], ip_address: str) -> int:
        """Calculate device risk score based on various factors."""
        try:
            risk_factors = {}
            
            # User agent analysis
            user_agent = device_data.get('userAgent', '').lower()
            ua_risk = 0
            
            for pattern in self.bot_patterns:
                if re.search(pattern, user_agent, re.IGNORECASE):
                    ua_risk = 80
                    break
            
            if not user_agent or len(user_agent) < 50:
                ua_risk = max(ua_risk, 60)
            
            risk_factors['user_agent_risk'] = ua_risk
            
            # Screen resolution analysis
            screen_resolution = device_data.get('screenResolution', '')
            screen_risk = 0
            
            if screen_resolution in self.suspicious_resolutions:
                screen_risk = 70
            elif not screen_resolution:
                screen_risk = 40
            
            risk_factors['screen_resolution_risk'] = screen_risk
            
            # Timezone analysis
            timezone_str = device_data.get('timezone', '')
            timezone_risk = 0
            
            if not timezone_str:
                timezone_risk = 30
            elif timezone_str in ['UTC', 'GMT']:  # Common in automation
                timezone_risk = 50
            
            risk_factors['timezone_risk'] = timezone_risk
            
            # Canvas fingerprint analysis
            canvas_fp = device_data.get('canvasFingerprint', '')
            canvas_risk = 0
            
            if not canvas_fp:
                canvas_risk = 60
            elif len(canvas_fp) < 10:  # Too simple
                canvas_risk = 40
            
            risk_factors['canvas_risk'] = canvas_risk
            
            # WebGL fingerprint analysis
            webgl_fp = device_data.get('webglFingerprint', '')
            webgl_risk = 0
            
            if not webgl_fp:
                webgl_risk = 50
            elif webgl_fp == 'not_supported':
                webgl_risk = 30
            
            risk_factors['webgl_risk'] = webgl_risk
            
            # Behavioral risk (default to medium if no data)
            behavioral_risk = 30
            risk_factors['behavioral_risk'] = behavioral_risk
            
            # Calculate weighted risk score
            total_risk = sum(
                risk_factors[factor] * self.risk_weights[factor]
                for factor in risk_factors
            )
            
            return min(100, max(0, int(total_risk)))
            
        except Exception as e:
            logger.warning(f"Risk calculation failed: {e}")
            return 50  # Default medium risk
    
    def _analyze_typing_patterns(self, typing_data: Dict[str, Any], anomaly_flags: List[str]) -> int:
        """Analyze typing patterns for human-like behavior."""
        try:
            if not typing_data:
                anomaly_flags.append("no_typing_data")
                return 30
            
            # Analyze keystroke timing
            keystroke_intervals = typing_data.get('keystrokeIntervals', [])
            if not keystroke_intervals:
                anomaly_flags.append("no_keystroke_timing")
                return 40
            
            # Check for too consistent timing (bot-like)
            if len(keystroke_intervals) > 5:
                avg_interval = sum(keystroke_intervals) / len(keystroke_intervals)
                variance = sum((x - avg_interval) ** 2 for x in keystroke_intervals) / len(keystroke_intervals)
                
                if variance < 100:  # Too consistent
                    anomaly_flags.append("consistent_typing")
                    return 20
                
                if avg_interval < 50:  # Too fast
                    anomaly_flags.append("fast_typing")
                    return 30
            
            return 80  # Normal typing pattern
            
        except Exception as e:
            logger.warning(f"Typing pattern analysis failed: {e}")
            return 50
    
    def _analyze_mouse_patterns(self, mouse_data: Dict[str, Any], anomaly_flags: List[str]) -> int:
        """Analyze mouse movement patterns."""
        try:
            if not mouse_data:
                anomaly_flags.append("no_mouse_data")
                return 30
            
            # Analyze mouse movements
            movements = mouse_data.get('movements', [])
            if not movements:
                anomaly_flags.append("no_mouse_movement")
                return 20
            
            # Check for linear movements (bot-like)
            if len(movements) > 10:
                linear_count = 0
                for i in range(1, len(movements) - 1):
                    prev_move = movements[i-1]
                    curr_move = movements[i]
                    next_move = movements[i+1]
                    
                    # Check if movement is too linear
                    if self._is_linear_movement(prev_move, curr_move, next_move):
                        linear_count += 1
                
                if linear_count / len(movements) > 0.8:
                    anomaly_flags.append("linear_mouse_movement")
                    return 25
            
            return 85  # Normal mouse pattern
            
        except Exception as e:
            logger.warning(f"Mouse pattern analysis failed: {e}")
            return 50
    
    def _analyze_interaction_timing(self, timing_data: Dict[str, Any], anomaly_flags: List[str]) -> int:
        """Analyze interaction timing patterns."""
        try:
            if not timing_data:
                anomaly_flags.append("no_timing_data")
                return 30
            
            # Analyze form fill time
            form_fill_time = timing_data.get('formFillTime', 0)
            if form_fill_time < 2000:  # Less than 2 seconds
                anomaly_flags.append("fast_form_fill")
                return 20
            
            if form_fill_time > 300000:  # More than 5 minutes
                anomaly_flags.append("slow_form_fill")
                return 40
            
            # Analyze page interaction time
            page_time = timing_data.get('pageInteractionTime', 0)
            if page_time < 1000:  # Less than 1 second
                anomaly_flags.append("minimal_page_interaction")
                return 30
            
            return 80  # Normal timing
            
        except Exception as e:
            logger.warning(f"Timing analysis failed: {e}")
            return 50
    
    def _is_linear_movement(self, prev_move: Dict, curr_move: Dict, next_move: Dict) -> bool:
        """Check if mouse movement is too linear (bot-like)."""
        try:
            # Calculate movement vectors
            dx1 = curr_move['x'] - prev_move['x']
            dy1 = curr_move['y'] - prev_move['y']
            dx2 = next_move['x'] - curr_move['x']
            dy2 = next_move['y'] - curr_move['y']
            
            # Check if movements are in same direction (linear)
            if dx1 == 0 and dx2 == 0:  # Vertical line
                return True
            if dy1 == 0 and dy2 == 0:  # Horizontal line
                return True
            
            # Check angle similarity
            if dx1 != 0 and dx2 != 0:
                slope1 = dy1 / dx1
                slope2 = dy2 / dx2
                if abs(slope1 - slope2) < 0.1:  # Very similar slopes
                    return True
            
            return False
            
        except (ZeroDivisionError, KeyError):
            return False
    
    def _get_ip_subnet(self, ip_address: str) -> str:
        """Get IP subnet for fingerprinting (privacy-preserving)."""
        try:
            ip = ipaddress.ip_address(ip_address)
            if ip.version == 4:
                # Use /24 subnet for IPv4
                network = ipaddress.ip_network(f"{ip}/24", strict=False)
                return str(network.network_address)
            else:
                # Use /64 subnet for IPv6
                network = ipaddress.ip_network(f"{ip}/64", strict=False)
                return str(network.network_address)
        except Exception:
            return "unknown"
    
    def get_service_info(self) -> Dict[str, Any]:
        """Get service information."""
        return {
            "fingerprinting_enabled": True,
            "behavioral_analysis_enabled": True,
            "risk_scoring_enabled": True,
            "bot_detection_patterns": len(self.bot_patterns),
            "risk_factors": list(self.risk_weights.keys()),
            "status": "operational"
        }