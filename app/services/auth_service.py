"""
Authentication service with advanced security features.

This module implements secure user registration and authentication with:
- Progressive delay and threat detection
- Device fingerprinting integration
- IP geolocation and reputation scoring
- Rate limiting and brute force protection
- Session management with JWT tokens
"""

import logging
import asyncio
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, Tuple, List
from dataclasses import dataclass
import json
import hashlib

from supabase import Client
from .crypto_service import CryptoService, CryptoServiceError
from .password_security_service import PasswordSecurityService, PasswordSecurityError
from .device_fingerprinting_service import DeviceFingerprintingService, DeviceFingerprintingError
from .ip_geolocation_service import IPGeolocationService, IPGeolocationError
from .session_manager import SessionManager, SessionManagerError
from .email_service import EmailService, EmailServiceError
from ..utils.logging import get_service_logger

logger = get_service_logger("auth_service")


@dataclass
class AuthAttempt:
    """Authentication attempt tracking."""
    ip_address: str
    email: str
    timestamp: datetime
    success: bool
    failure_reason: Optional[str]
    device_fingerprint: Optional[str]
    security_score: int
    progressive_delay: float


@dataclass
class ThreatDetectionResult:
    """Threat detection analysis result."""
    is_threat: bool
    threat_level: int  # 0-100
    threat_indicators: List[str]
    recommended_action: str  # 'allow', 'challenge', 'block'
    progressive_delay: float


@dataclass
class AuthenticationResult:
    """Authentication result with security context."""
    success: bool
    user_id: Optional[str]
    access_token: Optional[str]
    refresh_token: Optional[str]
    session_id: Optional[str]
    security_score: int
    threat_indicators: List[str]
    requires_additional_verification: bool
    message: str


class AuthServiceError(Exception):
    """Base exception for authentication service operations."""
    pass


class AuthService:
    """
    Advanced authentication service with comprehensive security features.
    
    Features:
    - Secure user registration with email verification
    - Multi-factor authentication support
    - Progressive delay for failed attempts
    - Device fingerprinting and behavioral analysis
    - IP geolocation and reputation scoring
    - Threat detection and automated response
    - Session management with JWT tokens
    """
    
    def __init__(self, supabase_client: Client, crypto_service: CryptoService,
                 password_service: PasswordSecurityService,
                 device_service: DeviceFingerprintingService,
                 ip_service: IPGeolocationService,
                 session_manager: SessionManager,
                 email_service: EmailService):
        """
        Initialize the authentication service.
        
        Args:
            supabase_client: Supabase client for user management
            crypto_service: Cryptographic service
            password_service: Password security service
            device_service: Device fingerprinting service
            ip_service: IP geolocation service
            session_manager: Session management service
            email_service: Email service for sending confirmation emails
        """
        self.supabase = supabase_client
        self.crypto_service = crypto_service
        self.password_service = password_service
        self.device_service = device_service
        self.ip_service = ip_service
        self.session_manager = session_manager
        self.email_service = email_service
        
        # Rate limiting configuration
        self.rate_limits = {
            'registration_per_ip_per_hour': 5,
            'login_attempts_per_ip_per_hour': 10,
            'login_attempts_per_email_per_hour': 5,
            'max_progressive_delay': 300.0  # 5 minutes max delay
        }
        
        # Threat detection thresholds
        self.threat_thresholds = {
            'low_risk': 30,
            'medium_risk': 60,
            'high_risk': 80,
            'block_threshold': 90
        }
        
        # Progressive delay configuration
        self.progressive_delay_config = {
            'base_delay': 1.0,  # 1 second base delay
            'multiplier': 2.0,  # Double delay each time
            'max_delay': 300.0  # 5 minutes maximum
        }
        
        # In-memory tracking (in production, use Redis)
        self.auth_attempts = {}  # ip_address -> List[AuthAttempt]
        self.email_attempts = {}  # email -> List[AuthAttempt]
        self.blocked_ips = {}  # ip_address -> block_until_timestamp
        
        logger.info("AuthService initialized with comprehensive security features")
    
    async def register_user(self, email: str, password: str, ip_address: str,
                          device_info: Optional[Dict[str, Any]] = None) -> AuthenticationResult:
        """
        Register a new user with comprehensive security validation.
        
        Args:
            email: User email address
            password: User password
            ip_address: Client IP address
            device_info: Device fingerprinting information
            
        Returns:
            AuthenticationResult with registration outcome
            
        Raises:
            AuthServiceError: If registration fails
        """
        try:
            logger.info(f"User registration attempt for {email} from {ip_address}")
            
            # Check rate limits
            if not self._check_registration_rate_limit(ip_address):
                logger.warning(f"Registration rate limit exceeded for IP {ip_address}")
                return AuthenticationResult(
                    success=False,
                    user_id=None,
                    access_token=None,
                    refresh_token=None,
                    session_id=None,
                    security_score=0,
                    threat_indicators=['rate_limit_exceeded'],
                    requires_additional_verification=False,
                    message="Too many registration attempts. Please try again later."
                )
            
            # Perform threat detection
            threat_result = await self._detect_threats(
                email, ip_address, device_info, 'registration'
            )
            
            if threat_result.recommended_action == 'block':
                logger.warning(f"Registration blocked for {email} due to threat detection")
                return AuthenticationResult(
                    success=False,
                    user_id=None,
                    access_token=None,
                    refresh_token=None,
                    session_id=None,
                    security_score=threat_result.threat_level,
                    threat_indicators=threat_result.threat_indicators,
                    requires_additional_verification=False,
                    message="Registration blocked due to security concerns."
                )
            
            # Apply progressive delay if needed
            if threat_result.progressive_delay > 0:
                logger.info(f"Applying progressive delay of {threat_result.progressive_delay}s")
                await asyncio.sleep(threat_result.progressive_delay)
            
            # Validate password policy
            try:
                policy_result = self.password_service.validate_new_password(
                    password, user_inputs=[email.split('@')[0]]
                )
                
                if not policy_result.is_valid:
                    logger.info(f"Password policy validation failed for {email}")
                    return AuthenticationResult(
                        success=False,
                        user_id=None,
                        access_token=None,
                        refresh_token=None,
                        session_id=None,
                        security_score=threat_result.threat_level,
                        threat_indicators=threat_result.threat_indicators,
                        requires_additional_verification=False,
                        message=f"Password does not meet security requirements: {', '.join(policy_result.violations)}"
                    )
                    
            except PasswordSecurityError as e:
                logger.error(f"Password validation error for {email}: {e}")
                raise AuthServiceError(f"Password validation failed: {e}")
            
            # Hash password
            try:
                password_hash, history_entry = self.password_service.hash_password_with_history(password)
            except PasswordSecurityError as e:
                logger.error(f"Password hashing failed for {email}: {e}")
                raise AuthServiceError(f"Password hashing failed: {e}")
            
            # Create user in custom auth system
            try:
                user_id = str(uuid.uuid4())
                
                # FIRST: Create entry in users table (required for foreign key constraint)
                # Create entry in user_credentials table (our main auth table)
                # SECURE FIX: Store full password hash in security_flags JSONB field
                # This avoids varchar(255) limitations while maintaining security
                credentials_data = {
                    'id': str(uuid.uuid4()),
                    'user_id': user_id,
                    'email': email[:255],  # Ensure email fits in varchar(255)
                    'password_hash': 'stored_in_security_flags',  # Placeholder for varchar(255) field
                    'password_salt': 'argon2id',  # Simple salt for varchar(255) field
                    'password_changed_at': datetime.now(timezone.utc).isoformat(),
                    'password_history': [history_entry],  # Keep full history in JSONB
                    'failed_login_attempts': 0,
                    'security_flags': {
                        'registration_ip': ip_address,
                        'registration_timestamp': datetime.now(timezone.utc).isoformat(),
                        'security_score': 100 - threat_result.threat_level,
                        'device_info': device_info,
                        'full_password_hash': password_hash,  # Store full hash here (JSONB has no length limit)
                        'password_algorithm': 'argon2id'
                    },
                    'created_at': datetime.now(timezone.utc).isoformat(),
                    'updated_at': datetime.now(timezone.utc).isoformat()
                }
                
                # Insert into user_credentials table
                credentials_result = self.supabase.table('user_credentials').insert(credentials_data).execute()
                
                if not credentials_result.data:
                    logger.error(f"Failed to create user credentials for {email}")
                    return AuthenticationResult(
                        success=False,
                        user_id=None,
                        access_token=None,
                        refresh_token=None,
                        session_id=None,
                        security_score=threat_result.threat_level,
                        threat_indicators=threat_result.threat_indicators,
                        requires_additional_verification=False,
                        message="User registration failed. Please try again."
                    )
                
                # Custom auth user created successfully in user_credentials table
                logger.info(f"Custom auth user created successfully: {user_id}")
                
                # Store additional security data
                await self._store_user_security_data(
                    user_id, ip_address, device_info, password_hash, history_entry
                )
                
                # Send confirmation email
                try:
                    email_response = await self.email_service.send_confirmation_email(email, user_id)
                    if email_response.success:
                        logger.info(f"Confirmation email sent successfully to {email}")
                    else:
                        logger.warning(f"Failed to send confirmation email to {email}: {email_response.message}")
                except EmailServiceError as e:
                    logger.error(f"Email service error for {email}: {e}")
                    # Don't fail registration if email fails - user can request resend
                except Exception as e:
                    logger.error(f"Unexpected error sending confirmation email to {email}: {e}")
                
                # Track successful registration
                self._track_auth_attempt(
                    ip_address, email, True, None, device_info, threat_result.threat_level
                )
                
                logger.info(f"User registration successful for {email} with ID {user_id}")
                
                return AuthenticationResult(
                    success=True,
                    user_id=user_id,
                    access_token=None,  # No tokens until email verification
                    refresh_token=None,
                    session_id=None,
                    security_score=100 - threat_result.threat_level,
                    threat_indicators=threat_result.threat_indicators,
                    requires_additional_verification=True,
                    message="Registration successful. Please check your email for verification."
                )
                
            except Exception as e:
                logger.error(f"Supabase registration error for {email}: {e}")
                
                # Track failed registration
                self._track_auth_attempt(
                    ip_address, email, False, str(e), device_info, threat_result.threat_level
                )
                
                raise AuthServiceError(f"User registration failed: {e}")
                
        except Exception as e:
            logger.error(f"User registration failed for {email}: {e}")
            raise AuthServiceError(f"Registration failed: {e}")
    
    async def authenticate_user(self, email: str, password: str, ip_address: str,
                              device_info: Optional[Dict[str, Any]] = None) -> AuthenticationResult:
        """
        Authenticate user with comprehensive security analysis.
        
        Args:
            email: User email address
            password: User password
            ip_address: Client IP address
            device_info: Device fingerprinting information
            
        Returns:
            AuthenticationResult with authentication outcome
            
        Raises:
            AuthServiceError: If authentication fails
        """
        try:
            logger.info(f"Authentication attempt for {email} from {ip_address}")
            
            # Check if IP is blocked
            if self._is_ip_blocked(ip_address):
                logger.warning(f"Authentication blocked for IP {ip_address} - temporarily blocked")
                return AuthenticationResult(
                    success=False,
                    user_id=None,
                    access_token=None,
                    refresh_token=None,
                    session_id=None,
                    security_score=0,
                    threat_indicators=['ip_blocked'],
                    requires_additional_verification=False,
                    message="Access temporarily blocked due to suspicious activity."
                )
            
            # Check rate limits
            if not self._check_login_rate_limits(ip_address, email):
                logger.warning(f"Login rate limit exceeded for {email} from {ip_address}")
                return AuthenticationResult(
                    success=False,
                    user_id=None,
                    access_token=None,
                    refresh_token=None,
                    session_id=None,
                    security_score=0,
                    threat_indicators=['rate_limit_exceeded'],
                    requires_additional_verification=False,
                    message="Too many login attempts. Please try again later."
                )
            
            # Perform threat detection
            threat_result = await self._detect_threats(
                email, ip_address, device_info, 'login'
            )
            
            if threat_result.recommended_action == 'block':
                logger.warning(f"Login blocked for {email} due to threat detection")
                self._block_ip_temporarily(ip_address)
                return AuthenticationResult(
                    success=False,
                    user_id=None,
                    access_token=None,
                    refresh_token=None,
                    session_id=None,
                    security_score=threat_result.threat_level,
                    threat_indicators=threat_result.threat_indicators,
                    requires_additional_verification=False,
                    message="Login blocked due to security concerns."
                )
            
            # Apply progressive delay
            if threat_result.progressive_delay > 0:
                logger.info(f"Applying progressive delay of {threat_result.progressive_delay}s")
                await asyncio.sleep(threat_result.progressive_delay)
            
            # Authenticate with custom auth system
            try:
                # Get user credentials from database
                credentials_result = self.supabase.table('user_credentials').select('*').eq('email', email).execute()
                
                if not credentials_result.data:
                    logger.info(f"Authentication failed for {email} - user not found")
                    
                    # Track failed attempt
                    self._track_auth_attempt(
                        ip_address, email, False, "user_not_found", 
                        device_info, threat_result.threat_level
                    )
                    
                    return AuthenticationResult(
                        success=False,
                        user_id=None,
                        access_token=None,
                        refresh_token=None,
                        session_id=None,
                        security_score=threat_result.threat_level,
                        threat_indicators=threat_result.threat_indicators,
                        requires_additional_verification=False,
                        message="Invalid email or password."
                    )
                
                user_credentials = credentials_result.data[0]
                user_id = user_credentials['user_id']
                
                # Get full password hash from security_flags (new format) or fallback to old format
                security_flags = user_credentials.get('security_flags', {})
                if isinstance(security_flags, dict) and 'full_password_hash' in security_flags:
                    stored_password_hash = security_flags['full_password_hash']
                else:
                    # Fallback to old format for existing users
                    stored_password_hash = user_credentials['password_hash']
                
                # Verify password
                try:
                    password_valid = self.crypto_service.verify_password(password, stored_password_hash)
                    if not password_valid:
                        logger.info(f"Authentication failed for {email} - invalid password")
                        
                        # Update failed login attempts
                        failed_attempts = user_credentials.get('failed_login_attempts', 0) + 1
                        self.supabase.table('user_credentials').update({
                            'failed_login_attempts': failed_attempts,
                            'last_failed_attempt': datetime.now(timezone.utc).isoformat()
                        }).eq('email', email).execute()
                        
                        # Track failed attempt
                        self._track_auth_attempt(
                            ip_address, email, False, "invalid_password", 
                            device_info, threat_result.threat_level
                        )
                        
                        return AuthenticationResult(
                            success=False,
                            user_id=None,
                            access_token=None,
                            refresh_token=None,
                            session_id=None,
                            security_score=threat_result.threat_level,
                            threat_indicators=threat_result.threat_indicators,
                            requires_additional_verification=False,
                            message="Invalid email or password."
                        )
                    
                    # Reset failed login attempts on successful authentication
                    self.supabase.table('user_credentials').update({
                        'failed_login_attempts': 0,
                        'last_failed_attempt': None
                    }).eq('email', email).execute()
                    
                except Exception as e:
                    logger.error(f"Password verification failed for {email}: {e}")
                    return AuthenticationResult(
                        success=False,
                        user_id=None,
                        access_token=None,
                        refresh_token=None,
                        session_id=None,
                        security_score=threat_result.threat_level,
                        threat_indicators=threat_result.threat_indicators,
                        requires_additional_verification=False,
                        message="Authentication processing failed."
                    )
                
                # Create secure session with device binding and fingerprinting
                try:
                    # Create session using session manager
                    session_data = await self.session_manager.create_session(
                        user_id=user_id,
                        email=email,
                        ip_address=ip_address,
                        user_agent=device_info.get('userAgent') if device_info else None,
                        device_info=device_info,
                        security_context={
                            'threat_level': threat_result.threat_level,
                            'threat_indicators': threat_result.threat_indicators,
                            'authentication_method': 'password'
                        }
                    )
                    
                    access_token = session_data.access_token
                    refresh_token = session_data.refresh_token
                    session_id = session_data.session_id
                    
                    # Track successful authentication
                    self._track_auth_attempt(
                        ip_address, email, True, None, device_info, threat_result.threat_level
                    )
                    
                    # Determine if additional verification is needed
                    requires_additional_verification = (
                        threat_result.recommended_action == 'challenge' or
                        threat_result.threat_level > self.threat_thresholds['medium_risk']
                    )
                    
                    logger.info(f"Authentication successful for {email} with security score {100 - threat_result.threat_level}")
                    
                    return AuthenticationResult(
                        success=True,
                        user_id=user_id,
                        access_token=access_token,
                        refresh_token=refresh_token,
                        session_id=session_id,
                        security_score=100 - threat_result.threat_level,
                        threat_indicators=threat_result.threat_indicators,
                        requires_additional_verification=requires_additional_verification,
                        message="Authentication successful."
                    )
                    
                except (SessionManagerError, DeviceFingerprintingError) as e:
                    logger.error(f"Session creation failed for {email}: {e}")
                    raise AuthServiceError(f"Authentication processing failed: {e}")
                
            except Exception as e:
                logger.error(f"Supabase authentication error for {email}: {e}")
                
                # Track failed attempt
                self._track_auth_attempt(
                    ip_address, email, False, str(e), device_info, threat_result.threat_level
                )
                
                return AuthenticationResult(
                    success=False,
                    user_id=None,
                    access_token=None,
                    refresh_token=None,
                    session_id=None,
                    security_score=threat_result.threat_level,
                    threat_indicators=threat_result.threat_indicators,
                    requires_additional_verification=False,
                    message="Authentication failed. Please try again."
                )
                
        except Exception as e:
            logger.error(f"Authentication failed for {email}: {e}")
            raise AuthServiceError(f"Authentication failed: {e}")
    
    async def _detect_threats(self, email: str, ip_address: str,
                            device_info: Optional[Dict[str, Any]], 
                            operation: str) -> ThreatDetectionResult:
        """Comprehensive threat detection analysis."""
        try:
            threat_indicators = []
            threat_scores = []
            
            # IP geolocation and reputation analysis
            try:
                location_risk = self.ip_service.assess_location_risk(ip_address)
                threat_scores.append(location_risk.risk_score)
                threat_indicators.extend(location_risk.risk_factors)
            except IPGeolocationError as e:
                logger.warning(f"IP geolocation analysis failed: {e}")
                threat_scores.append(30)  # Default medium risk
            
            # Device fingerprinting analysis
            if device_info:
                try:
                    device_fingerprint = self.device_service.generate_device_fingerprint(
                        device_info, ip_address
                    )
                    threat_scores.append(device_fingerprint.risk_score)
                    
                    if device_fingerprint.risk_score > 70:
                        threat_indicators.append('suspicious_device')
                        
                    # Behavioral analysis if available
                    if 'behavioralData' in device_info:
                        behavioral_analysis = self.device_service.analyze_behavioral_patterns(
                            device_info['behavioralData']
                        )
                        threat_scores.append(100 - behavioral_analysis.overall_behavior_score)
                        threat_indicators.extend(behavioral_analysis.anomaly_flags)
                        
                except DeviceFingerprintingError as e:
                    logger.warning(f"Device fingerprinting failed: {e}")
                    threat_scores.append(40)  # Default medium-high risk
            else:
                threat_scores.append(50)  # No device info = medium risk
                threat_indicators.append('no_device_info')
            
            # Historical analysis
            historical_risk = self._analyze_historical_patterns(ip_address, email, operation)
            threat_scores.append(historical_risk)
            
            # Calculate overall threat level
            threat_level = int(sum(threat_scores) / len(threat_scores))
            
            # Determine recommended action
            if threat_level >= self.threat_thresholds['block_threshold']:
                recommended_action = 'block'
            elif threat_level >= self.threat_thresholds['high_risk']:
                recommended_action = 'challenge'
            else:
                recommended_action = 'allow'
            
            # Calculate progressive delay
            progressive_delay = self._calculate_progressive_delay(ip_address, email, threat_level)
            
            return ThreatDetectionResult(
                is_threat=threat_level > self.threat_thresholds['low_risk'],
                threat_level=threat_level,
                threat_indicators=threat_indicators,
                recommended_action=recommended_action,
                progressive_delay=progressive_delay
            )
            
        except Exception as e:
            logger.error(f"Threat detection failed: {e}")
            # Return safe defaults
            return ThreatDetectionResult(
                is_threat=True,
                threat_level=60,
                threat_indicators=['threat_detection_error'],
                recommended_action='challenge',
                progressive_delay=5.0
            )
    
    def _analyze_historical_patterns(self, ip_address: str, email: str, operation: str) -> int:
        """Analyze historical patterns for risk assessment."""
        try:
            risk_score = 0
            
            # Check IP history
            ip_attempts = self.auth_attempts.get(ip_address, [])
            if ip_attempts:
                recent_attempts = [
                    attempt for attempt in ip_attempts
                    if (datetime.now(timezone.utc) - attempt.timestamp).total_seconds() < 3600
                ]
                
                failed_attempts = [attempt for attempt in recent_attempts if not attempt.success]
                
                if len(failed_attempts) > 3:
                    risk_score += 40
                if len(recent_attempts) > 10:
                    risk_score += 30
            
            # Check email history
            email_attempts = self.email_attempts.get(email, [])
            if email_attempts:
                recent_email_attempts = [
                    attempt for attempt in email_attempts
                    if (datetime.now(timezone.utc) - attempt.timestamp).total_seconds() < 3600
                ]
                
                failed_email_attempts = [attempt for attempt in recent_email_attempts if not attempt.success]
                
                if len(failed_email_attempts) > 2:
                    risk_score += 35
            
            return min(100, risk_score)
            
        except Exception as e:
            logger.warning(f"Historical pattern analysis failed: {e}")
            return 30
    
    def _calculate_progressive_delay(self, ip_address: str, email: str, threat_level: int) -> float:
        """Calculate progressive delay based on failed attempts and threat level."""
        try:
            # Get recent failed attempts
            ip_attempts = self.auth_attempts.get(ip_address, [])
            email_attempts = self.email_attempts.get(email, [])
            
            recent_ip_failures = len([
                attempt for attempt in ip_attempts
                if not attempt.success and 
                (datetime.now(timezone.utc) - attempt.timestamp).total_seconds() < 3600
            ])
            
            recent_email_failures = len([
                attempt for attempt in email_attempts
                if not attempt.success and 
                (datetime.now(timezone.utc) - attempt.timestamp).total_seconds() < 3600
            ])
            
            # Calculate base delay from failures
            max_failures = max(recent_ip_failures, recent_email_failures)
            base_delay = self.progressive_delay_config['base_delay']
            multiplier = self.progressive_delay_config['multiplier']
            
            failure_delay = base_delay * (multiplier ** max_failures)
            
            # Apply threat level multiplier
            threat_multiplier = 1.0 + (threat_level / 100.0)
            total_delay = failure_delay * threat_multiplier
            
            # Cap at maximum delay
            return min(total_delay, self.progressive_delay_config['max_delay'])
            
        except Exception as e:
            logger.warning(f"Progressive delay calculation failed: {e}")
            return 1.0
    
    def _check_registration_rate_limit(self, ip_address: str) -> bool:
        """Check registration rate limit for IP address."""
        try:
            ip_attempts = self.auth_attempts.get(ip_address, [])
            recent_registrations = [
                attempt for attempt in ip_attempts
                if (datetime.now(timezone.utc) - attempt.timestamp).total_seconds() < 3600
            ]
            
            return len(recent_registrations) < self.rate_limits['registration_per_ip_per_hour']
            
        except Exception as e:
            logger.warning(f"Registration rate limit check failed: {e}")
            return False  # Fail closed
    
    def _check_login_rate_limits(self, ip_address: str, email: str) -> bool:
        """Check login rate limits for IP and email."""
        try:
            # Check IP rate limit
            ip_attempts = self.auth_attempts.get(ip_address, [])
            recent_ip_attempts = [
                attempt for attempt in ip_attempts
                if (datetime.now(timezone.utc) - attempt.timestamp).total_seconds() < 3600
            ]
            
            if len(recent_ip_attempts) >= self.rate_limits['login_attempts_per_ip_per_hour']:
                return False
            
            # Check email rate limit
            email_attempts = self.email_attempts.get(email, [])
            recent_email_attempts = [
                attempt for attempt in email_attempts
                if (datetime.now(timezone.utc) - attempt.timestamp).total_seconds() < 3600
            ]
            
            if len(recent_email_attempts) >= self.rate_limits['login_attempts_per_email_per_hour']:
                return False
            
            return True
            
        except Exception as e:
            logger.warning(f"Login rate limit check failed: {e}")
            return False  # Fail closed
    
    def _is_ip_blocked(self, ip_address: str) -> bool:
        """Check if IP address is temporarily blocked."""
        try:
            block_until = self.blocked_ips.get(ip_address)
            if block_until:
                if datetime.now(timezone.utc) < block_until:
                    return True
                else:
                    # Block expired, remove it
                    del self.blocked_ips[ip_address]
            
            return False
            
        except Exception as e:
            logger.warning(f"IP block check failed: {e}")
            return False
    
    def _block_ip_temporarily(self, ip_address: str, duration_minutes: int = 30):
        """Temporarily block an IP address."""
        try:
            block_until = datetime.now(timezone.utc) + timedelta(minutes=duration_minutes)
            self.blocked_ips[ip_address] = block_until
            logger.warning(f"IP {ip_address} blocked until {block_until}")
            
        except Exception as e:
            logger.error(f"Failed to block IP {ip_address}: {e}")
    
    def _track_auth_attempt(self, ip_address: str, email: str, success: bool,
                          failure_reason: Optional[str], device_info: Optional[Dict[str, Any]],
                          security_score: int):
        """Track authentication attempt for analysis."""
        try:
            device_fingerprint = None
            if device_info:
                try:
                    fingerprint = self.device_service.generate_device_fingerprint(
                        device_info, ip_address
                    )
                    device_fingerprint = fingerprint.fingerprint_id
                except:
                    pass
            
            attempt = AuthAttempt(
                ip_address=ip_address,
                email=email,
                timestamp=datetime.now(timezone.utc),
                success=success,
                failure_reason=failure_reason,
                device_fingerprint=device_fingerprint,
                security_score=security_score,
                progressive_delay=0.0
            )
            
            # Track by IP
            if ip_address not in self.auth_attempts:
                self.auth_attempts[ip_address] = []
            self.auth_attempts[ip_address].append(attempt)
            
            # Track by email
            if email not in self.email_attempts:
                self.email_attempts[email] = []
            self.email_attempts[email].append(attempt)
            
            # Clean up old attempts (keep last 24 hours)
            cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
            self.auth_attempts[ip_address] = [
                a for a in self.auth_attempts[ip_address] if a.timestamp > cutoff
            ]
            self.email_attempts[email] = [
                a for a in self.email_attempts[email] if a.timestamp > cutoff
            ]
            
        except Exception as e:
            logger.warning(f"Failed to track auth attempt: {e}")
    
    async def _store_user_security_data(self, user_id: str, ip_address: str,
                                      device_info: Optional[Dict[str, Any]],
                                      password_hash: str, history_entry: str):
        """Store additional user security data."""
        try:
            # Create audit log entry
            audit_data = {
                'id': str(uuid.uuid4()),
                'user_id': user_id,
                'event_type': 'user_registration',
                'event_category': 'authentication',
                'severity': 'low',
                'success': True,
                'ip_address': ip_address,
                'device_fingerprint': device_info or {},
                'security_context': {
                    'registration_method': 'email_password',
                    'password_strength': 'validated',
                    'device_info': device_info
                },
                'created_at': datetime.now(timezone.utc).isoformat()
            }
            
            # Insert audit log
            self.supabase.table('auth_audit_log').insert(audit_data).execute()
            
            logger.info(f"Stored security data for user {user_id}")
            
        except Exception as e:
            logger.warning(f"Failed to store user security data: {e}")
    

    def get_service_info(self) -> Dict[str, Any]:
        """Get service information."""
        session_stats = self.session_manager.get_session_stats()
        
        return {
            "rate_limits": self.rate_limits,
            "threat_thresholds": self.threat_thresholds,
            "progressive_delay_enabled": True,
            "device_fingerprinting_enabled": True,
            "ip_geolocation_enabled": True,
            "behavioral_analysis_enabled": True,
            "session_management_enabled": True,
            "session_stats": session_stats,
            "tracked_ips": len(self.auth_attempts),
            "blocked_ips": len(self.blocked_ips),
            "status": "operational"
        }

    async def refresh_token(self, refresh_token: str, ip_address: str,
                          user_agent: Optional[str] = None,
                          device_info: Optional[Dict[str, Any]] = None) -> AuthenticationResult:
        """
        Refresh authentication tokens with security validation.
        
        Args:
            refresh_token: JWT refresh token
            ip_address: Client IP address
            user_agent: Client user agent string
            device_info: Device fingerprinting information
            
        Returns:
            AuthenticationResult with new tokens
            
        Raises:
            AuthServiceError: If token refresh fails
        """
        try:
            logger.info(f"Token refresh attempt from {ip_address}")
            
            # Use session manager to refresh tokens
            refresh_result = await self.session_manager.refresh_session(
                refresh_token=refresh_token,
                ip_address=ip_address,
                user_agent=user_agent,
                device_info=device_info
            )
            
            if not refresh_result.success:
                logger.warning(f"Token refresh failed from {ip_address}: {refresh_result.message}")
                return AuthenticationResult(
                    success=False,
                    user_id=None,
                    access_token=None,
                    refresh_token=None,
                    session_id=None,
                    security_score=refresh_result.security_score,
                    threat_indicators=refresh_result.threat_indicators,
                    requires_additional_verification=False,
                    message=refresh_result.message
                )
            
            logger.info(f"Token refresh successful from {ip_address}")
            
            return AuthenticationResult(
                success=True,
                user_id=None,  # User ID not needed for refresh response
                access_token=refresh_result.new_access_token,
                refresh_token=refresh_result.new_refresh_token,
                session_id=refresh_result.new_session_id,
                security_score=refresh_result.security_score,
                threat_indicators=refresh_result.threat_indicators,
                requires_additional_verification=False,
                message="Tokens refreshed successfully"
            )
            
        except SessionManagerError as e:
            logger.error(f"Token refresh failed from {ip_address}: {e}")
            raise AuthServiceError(f"Token refresh failed: {e}")
        except Exception as e:
            logger.error(f"Unexpected error during token refresh from {ip_address}: {e}")
            raise AuthServiceError(f"Token refresh failed: {e}")
    
    async def validate_session(self, access_token: str, ip_address: str,
                             user_agent: Optional[str] = None) -> AuthenticationResult:
        """
        Validate a session token with security checks.
        
        Args:
            access_token: JWT access token to validate
            ip_address: Client IP address
            user_agent: Client user agent string
            
        Returns:
            AuthenticationResult with validation outcome
            
        Raises:
            AuthServiceError: If session validation fails
        """
        try:
            logger.debug(f"Session validation from {ip_address}")
            
            # Use session manager to validate session
            validation_result = await self.session_manager.validate_session(
                session_token=access_token,
                ip_address=ip_address,
                user_agent=user_agent
            )
            
            if not validation_result.is_valid:
                logger.debug(f"Session validation failed from {ip_address}: {validation_result.message}")
                return AuthenticationResult(
                    success=False,
                    user_id=validation_result.user_id,
                    access_token=None,
                    refresh_token=None,
                    session_id=None,
                    security_score=validation_result.security_score,
                    threat_indicators=validation_result.threat_indicators,
                    requires_additional_verification=validation_result.requires_refresh,
                    message=validation_result.message
                )
            
            logger.debug(f"Session validation successful for user {validation_result.user_id}")
            
            return AuthenticationResult(
                success=True,
                user_id=validation_result.user_id,
                access_token=access_token,
                refresh_token=None,  # Don't return refresh token in validation
                session_id=validation_result.session_data.session_id if validation_result.session_data else None,
                security_score=validation_result.security_score,
                threat_indicators=validation_result.threat_indicators,
                requires_additional_verification=False,
                message="Session is valid"
            )
            
        except SessionManagerError as e:
            logger.error(f"Session validation failed from {ip_address}: {e}")
            raise AuthServiceError(f"Session validation failed: {e}")
        except Exception as e:
            logger.error(f"Unexpected error during session validation from {ip_address}: {e}")
            raise AuthServiceError(f"Session validation failed: {e}")
    
    async def logout_user(self, session_id: str, user_id: Optional[str] = None, 
                        all_devices: bool = False) -> bool:
        """
        Logout user and invalidate session(s).
        
        Args:
            session_id: Session identifier to invalidate
            user_id: User identifier (for all devices logout)
            all_devices: Whether to logout from all devices
            
        Returns:
            True if logout was successful
            
        Raises:
            AuthServiceError: If logout fails
        """
        try:
            logger.info(f"Logout request for session {session_id}, all_devices={all_devices}")
            
            if all_devices and user_id:
                # Invalidate all user sessions
                invalidated_count = await self.session_manager.invalidate_all_user_sessions(
                    user_id=user_id,
                    reason='user_logout_all_devices'
                )
                logger.info(f"Invalidated {invalidated_count} sessions for user {user_id}")
                return invalidated_count > 0
            else:
                # Invalidate single session
                success = await self.session_manager.invalidate_session(
                    session_id=session_id,
                    reason='user_logout'
                )
                logger.info(f"Session {session_id} invalidated: {success}")
                return success
                
        except SessionManagerError as e:
            logger.error(f"Logout failed for session {session_id}: {e}")
            raise AuthServiceError(f"Logout failed: {e}")
        except Exception as e:
            logger.error(f"Unexpected error during logout for session {session_id}: {e}")
            raise AuthServiceError(f"Logout failed: {e}")
    
    async def get_user_sessions(self, user_id: str) -> List[Dict[str, Any]]:
        """
        Get all active sessions for a user.
        
        Args:
            user_id: User identifier
            
        Returns:
            List of session information dictionaries
            
        Raises:
            AuthServiceError: If session retrieval fails
        """
        try:
            logger.debug(f"Getting sessions for user {user_id}")
            
            sessions = await self.session_manager.get_user_sessions(user_id)
            
            # Convert to safe format for API response
            session_list = []
            for session in sessions:
                session_info = {
                    'session_id': session.session_id,
                    'created_at': session.created_at.isoformat(),
                    'last_accessed': session.last_accessed.isoformat(),
                    'ip_address': session.ip_address,
                    'user_agent': session.user_agent,
                    'security_score': session.security_score,
                    'is_active': session.is_active,
                    'device_fingerprint': session.device_fingerprint,
                    'location': session.ip_geolocation.get('city', 'Unknown') if session.ip_geolocation else 'Unknown'
                }
                session_list.append(session_info)
            
            logger.debug(f"Found {len(session_list)} sessions for user {user_id}")
            return session_list
            
        except SessionManagerError as e:
            logger.error(f"Failed to get sessions for user {user_id}: {e}")
            raise AuthServiceError(f"Session retrieval failed: {e}")
        except Exception as e:
            logger.error(f"Unexpected error getting sessions for user {user_id}: {e}")
            raise AuthServiceError(f"Session retrieval failed: {e}")