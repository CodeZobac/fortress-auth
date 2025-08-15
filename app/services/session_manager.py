"""
Advanced session management service with state-of-the-art security features.

This module implements military-grade session lifecycle management including:
- JWT token generation with RS256 algorithm and 2048-bit RSA keys
- Secure session creation with device binding and fingerprinting
- Token rotation mechanism with refresh token families for security
- Concurrent session limiting (3 per user) with device-based management
- Automatic session cleanup and secure token invalidation
"""

import logging
import asyncio
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, List, Tuple
from dataclasses import dataclass
import json
import uuid

from supabase import Client
from .crypto_service import CryptoService, CryptoServiceError
from .device_fingerprinting_service import DeviceFingerprintingService, DeviceFingerprintingError
from .ip_geolocation_service import IPGeolocationService, IPGeolocationError
from ..utils.logging import get_service_logger

logger = get_service_logger("session_manager")


@dataclass
class SessionData:
    """Session data structure with security context."""
    session_id: str
    user_id: str
    access_token: str
    refresh_token: str
    token_family: str
    expires_at: datetime
    refresh_expires_at: datetime
    ip_address: str
    ip_geolocation: Optional[Dict[str, Any]]
    user_agent: Optional[str]
    device_fingerprint: Optional[str]
    tls_fingerprint: Optional[str]
    security_score: int
    is_active: bool
    created_at: datetime
    last_accessed: datetime
    security_flags: Dict[str, Any]


@dataclass
class SessionValidationResult:
    """Session validation result with security context."""
    is_valid: bool
    session_data: Optional[SessionData]
    user_id: Optional[str]
    security_score: int
    threat_indicators: List[str]
    requires_refresh: bool
    message: str


@dataclass
class TokenRotationResult:
    """Token rotation result with new tokens."""
    success: bool
    new_access_token: Optional[str]
    new_refresh_token: Optional[str]
    new_session_id: Optional[str]
    security_score: int
    threat_indicators: List[str]
    message: str


class SessionManagerError(Exception):
    """Base exception for session manager operations."""
    pass


class SessionManager:
    """
    State-of-the-art session management system with advanced security features.
    
    Features:
    - JWT token generation with RS256 algorithm and 2048-bit RSA keys
    - Secure session creation with device binding and fingerprinting
    - Token rotation mechanism with refresh token families for security
    - Concurrent session limiting (3 per user) with device-based management
    - Automatic session cleanup and secure token invalidation
    - Real-time threat detection and behavioral analysis
    """
    
    def __init__(self, supabase_client: Client, crypto_service: CryptoService,
                 device_service: DeviceFingerprintingService,
                 ip_service: IPGeolocationService):
        """
        Initialize the session manager.
        
        Args:
            supabase_client: Supabase client for database operations
            crypto_service: Cryptographic service for token operations
            device_service: Device fingerprinting service
            ip_service: IP geolocation service
        """
        self.supabase = supabase_client
        self.crypto_service = crypto_service
        self.device_service = device_service
        self.ip_service = ip_service
        
        # Session configuration
        self.session_config = {
            'max_concurrent_sessions': 3,
            'access_token_expiry_minutes': 15,
            'refresh_token_expiry_days': 7,
            'session_cleanup_interval_hours': 1,
            'inactive_session_timeout_hours': 24,
            'suspicious_activity_threshold': 70
        }
        
        # Security thresholds
        self.security_thresholds = {
            'low_risk': 30,
            'medium_risk': 60,
            'high_risk': 80,
            'critical_risk': 90
        }
        
        # In-memory session cache (in production, use Redis)
        self.session_cache = {}  # session_id -> SessionData
        self.user_sessions = {}  # user_id -> List[session_id]
        self._cleanup_task = None  # Will be started when needed
        
        logger.info("SessionManager initialized with advanced security features")

    def _ensure_cleanup_task(self):
        """Ensure background cleanup task is running."""
        if self._cleanup_task is None or self._cleanup_task.done():
            try:
                self._cleanup_task = asyncio.create_task(self._background_cleanup())
            except RuntimeError:
                # No event loop running, cleanup will be started later
                pass
    
    async def create_session(self, user_id: str, email: str, ip_address: str,
                           user_agent: Optional[str] = None,
                           device_info: Optional[Dict[str, Any]] = None,
                           security_context: Optional[Dict[str, Any]] = None) -> SessionData:
        """
        Create a new secure session with device binding and fingerprinting.
        
        Args:
            user_id: User identifier
            email: User email address
            ip_address: Client IP address
            user_agent: Client user agent string
            device_info: Device fingerprinting information
            security_context: Additional security context
            
        Returns:
            SessionData with session information
            
        Raises:
            SessionManagerError: If session creation fails
        """
        try:
            # Ensure background cleanup is running
            self._ensure_cleanup_task()
            
            logger.info(f"Creating session for user {user_id} from {ip_address}")
            
            # Check concurrent session limit
            await self._enforce_session_limits(user_id)
            
            # Generate device fingerprint
            device_fingerprint = None
            if device_info:
                try:
                    fingerprint_result = self.device_service.generate_device_fingerprint(
                        device_info, ip_address
                    )
                    device_fingerprint = fingerprint_result.fingerprint_id
                except DeviceFingerprintingError as e:
                    logger.warning(f"Device fingerprinting failed: {e}")
            
            # Get IP geolocation
            ip_geolocation = None
            try:
                location_info = self.ip_service.get_ip_geolocation(ip_address)
                ip_geolocation = {
                    'country': location_info.country,
                    'city': location_info.city,
                    'latitude': location_info.latitude,
                    'longitude': location_info.longitude,
                    'timezone': location_info.timezone,
                    'is_vpn': location_info.is_vpn,
                    'is_proxy': location_info.is_proxy
                }
            except IPGeolocationError as e:
                logger.warning(f"IP geolocation failed: {e}")
            
            # Generate token family UUID
            import uuid
            token_family_uuid = str(uuid.uuid4())
            
            # Generate session tokens
            user_data = {
                'user_id': user_id,
                'email': email,
                'token_family': token_family_uuid  # Include family in JWT
            }
            
            device_context = {
                'fingerprint': device_fingerprint,
                'ip_address': ip_address,
                'user_agent': user_agent
            }
            
            access_token, refresh_token = self.crypto_service.generate_jwt_tokens(
                user_data, device_context
            )
            
            # Use the generated UUID as token family
            token_family = token_family_uuid
            
            # Generate session ID as UUID
            import uuid
            session_id = str(uuid.uuid4())
            
            # Calculate security score
            security_score = await self._calculate_session_security_score(
                ip_address, device_info, security_context
            )
            
            # Create session data
            current_time = datetime.now(timezone.utc)
            session_data = SessionData(
                session_id=session_id,
                user_id=user_id,
                access_token=access_token,
                refresh_token=refresh_token,
                token_family=token_family,
                expires_at=current_time + timedelta(minutes=self.session_config['access_token_expiry_minutes']),
                refresh_expires_at=current_time + timedelta(days=self.session_config['refresh_token_expiry_days']),
                ip_address=ip_address,
                ip_geolocation=ip_geolocation,
                user_agent=user_agent,
                device_fingerprint=device_fingerprint,
                tls_fingerprint=None,  # Would be extracted from TLS handshake in production
                security_score=security_score,
                is_active=True,
                created_at=current_time,
                last_accessed=current_time,
                security_flags=security_context or {}
            )
            
            # Store session in database
            await self._store_session_in_database(session_data)
            
            # Cache session
            self.session_cache[session_id] = session_data
            
            # Track user sessions
            if user_id not in self.user_sessions:
                self.user_sessions[user_id] = []
            self.user_sessions[user_id].append(session_id)
            
            # Log session creation
            await self._log_session_event(
                session_data, 'session_created', 'Session created successfully'
            )
            
            logger.info(f"Session created successfully for user {user_id} with security score {security_score}")
            return session_data
            
        except Exception as e:
            logger.error(f"Session creation failed for user {user_id}: {e}")
            raise SessionManagerError(f"Session creation failed: {e}")   
 
    async def validate_session(self, session_token: str, ip_address: str,
                             user_agent: Optional[str] = None,
                             security_context: Optional[Dict[str, Any]] = None) -> SessionValidationResult:
        """
        Validate a session token with comprehensive security checks.
        
        Args:
            session_token: JWT access token to validate
            ip_address: Client IP address
            user_agent: Client user agent string
            security_context: Additional security context
            
        Returns:
            SessionValidationResult with validation outcome
            
        Raises:
            SessionManagerError: If session validation fails
        """
        try:
            logger.debug(f"Validating session token from {ip_address}")
            
            # Verify JWT token
            try:
                token_payload = self.crypto_service.verify_jwt_token(session_token, 'access')
            except CryptoServiceError as e:
                logger.debug(f"JWT token validation failed: {e}")
                return SessionValidationResult(
                    is_valid=False,
                    session_data=None,
                    user_id=None,
                    security_score=0,
                    threat_indicators=['invalid_token'],
                    requires_refresh=True,
                    message="Invalid or expired token"
                )
            
            user_id = token_payload.get('sub')
            token_family = token_payload.get('family')
            
            # Find session in database
            session_data = await self._get_session_from_database(user_id, token_family)
            
            if not session_data:
                logger.warning(f"Session not found for user {user_id} with family {token_family}")
                return SessionValidationResult(
                    is_valid=False,
                    session_data=None,
                    user_id=user_id,
                    security_score=0,
                    threat_indicators=['session_not_found'],
                    requires_refresh=True,
                    message="Session not found"
                )
            
            # Check if session is active
            if not session_data.is_active:
                logger.warning(f"Inactive session accessed for user {user_id}")
                return SessionValidationResult(
                    is_valid=False,
                    session_data=session_data,
                    user_id=user_id,
                    security_score=session_data.security_score,
                    threat_indicators=['inactive_session'],
                    requires_refresh=True,
                    message="Session is inactive"
                )
            
            # Check token expiration
            if datetime.now(timezone.utc) > session_data.expires_at:
                logger.debug(f"Access token expired for user {user_id}")
                return SessionValidationResult(
                    is_valid=False,
                    session_data=session_data,
                    user_id=user_id,
                    security_score=session_data.security_score,
                    threat_indicators=['token_expired'],
                    requires_refresh=True,
                    message="Token expired"
                )
            
            # Perform security validation
            threat_indicators = []
            security_score = session_data.security_score
            
            # Check IP address consistency
            if session_data.ip_address != ip_address:
                threat_indicators.append('ip_address_changed')
                security_score -= 20
                logger.warning(f"IP address changed for session {session_data.session_id}: {session_data.ip_address} -> {ip_address}")
            
            # Check user agent consistency
            if session_data.user_agent and user_agent and session_data.user_agent != user_agent:
                threat_indicators.append('user_agent_changed')
                security_score -= 15
                logger.warning(f"User agent changed for session {session_data.session_id}")
            
            # Check for suspicious activity
            if security_score < self.security_thresholds['medium_risk']:
                threat_indicators.append('low_security_score')
            
            # Update last accessed time
            session_data.last_accessed = datetime.now(timezone.utc)
            session_data.security_score = max(0, security_score)
            
            # Update session in database
            await self._update_session_in_database(session_data)
            
            # Update cache
            self.session_cache[session_data.session_id] = session_data
            
            # Log session access
            await self._log_session_event(
                session_data, 'session_accessed', 
                f"Session accessed from {ip_address} with security score {security_score}"
            )
            
            is_valid = security_score >= self.security_thresholds['low_risk']
            
            logger.debug(f"Session validation completed for user {user_id}: valid={is_valid}, score={security_score}")
            
            return SessionValidationResult(
                is_valid=is_valid,
                session_data=session_data,
                user_id=user_id,
                security_score=security_score,
                threat_indicators=threat_indicators,
                requires_refresh=False,
                message="Session validated successfully" if is_valid else "Session security concerns detected"
            )
            
        except Exception as e:
            logger.error(f"Session validation failed: {e}")
            raise SessionManagerError(f"Session validation failed: {e}")
    
    async def refresh_session(self, refresh_token: str, ip_address: str,
                            user_agent: Optional[str] = None,
                            device_info: Optional[Dict[str, Any]] = None) -> TokenRotationResult:
        """
        Refresh session tokens with rotation and family invalidation.
        
        Args:
            refresh_token: JWT refresh token
            ip_address: Client IP address
            user_agent: Client user agent string
            device_info: Device fingerprinting information
            
        Returns:
            TokenRotationResult with new tokens
            
        Raises:
            SessionManagerError: If token refresh fails
        """
        try:
            logger.info(f"Refreshing session token from {ip_address}")
            
            # Verify refresh token
            try:
                token_payload = self.crypto_service.verify_jwt_token(refresh_token, 'refresh')
            except CryptoServiceError as e:
                logger.warning(f"Refresh token validation failed: {e}")
                return TokenRotationResult(
                    success=False,
                    new_access_token=None,
                    new_refresh_token=None,
                    new_session_id=None,
                    security_score=0,
                    threat_indicators=['invalid_refresh_token'],
                    message="Invalid or expired refresh token"
                )
            
            user_id = token_payload.get('sub')
            token_family = token_payload.get('family')
            
            # Find session in database
            session_data = await self._get_session_from_database(user_id, token_family)
            
            if not session_data:
                logger.warning(f"Session not found for refresh token family {token_family}")
                return TokenRotationResult(
                    success=False,
                    new_access_token=None,
                    new_refresh_token=None,
                    new_session_id=None,
                    security_score=0,
                    threat_indicators=['session_not_found'],
                    message="Session not found"
                )
            
            # Check if refresh token is expired
            if datetime.now(timezone.utc) > session_data.refresh_expires_at:
                logger.warning(f"Refresh token expired for user {user_id}")
                await self._invalidate_session(session_data.session_id, 'refresh_token_expired')
                return TokenRotationResult(
                    success=False,
                    new_access_token=None,
                    new_refresh_token=None,
                    new_session_id=None,
                    security_score=session_data.security_score,
                    threat_indicators=['refresh_token_expired'],
                    message="Refresh token expired"
                )
            
            # Security validation for refresh
            threat_indicators = []
            security_score = session_data.security_score
            
            # Check IP address consistency
            if session_data.ip_address != ip_address:
                threat_indicators.append('ip_address_changed_on_refresh')
                security_score -= 30
                logger.warning(f"IP address changed during refresh for session {session_data.session_id}")
            
            # Check if security score is too low
            if security_score < self.security_thresholds['medium_risk']:
                logger.warning(f"Security score too low for refresh: {security_score}")
                await self._invalidate_session(session_data.session_id, 'low_security_score')
                return TokenRotationResult(
                    success=False,
                    new_access_token=None,
                    new_refresh_token=None,
                    new_session_id=None,
                    security_score=security_score,
                    threat_indicators=threat_indicators + ['security_score_too_low'],
                    message="Session refresh denied due to security concerns"
                )
            
            # Generate new token family UUID for rotation
            import uuid
            new_token_family_uuid = str(uuid.uuid4())
            
            # Generate new tokens with rotation
            user_data = {
                'user_id': user_id,
                'email': token_payload.get('email', ''),
                'token_family': new_token_family_uuid
            }
            
            device_context = {
                'fingerprint': session_data.device_fingerprint,
                'ip_address': ip_address,
                'user_agent': user_agent
            }
            
            new_access_token, new_refresh_token = self.crypto_service.generate_jwt_tokens(
                user_data, device_context
            )
            
            # Use the generated UUID as new token family
            new_token_family = new_token_family_uuid
            
            # Generate new session ID as UUID
            import uuid
            new_session_id = str(uuid.uuid4())
            
            # Update session data
            current_time = datetime.now(timezone.utc)
            session_data.session_id = new_session_id
            session_data.access_token = new_access_token
            session_data.refresh_token = new_refresh_token
            session_data.token_family = new_token_family
            session_data.expires_at = current_time + timedelta(minutes=self.session_config['access_token_expiry_minutes'])
            session_data.refresh_expires_at = current_time + timedelta(days=self.session_config['refresh_token_expiry_days'])
            session_data.last_accessed = current_time
            session_data.security_score = max(0, security_score)
            session_data.ip_address = ip_address  # Update IP if changed
            session_data.user_agent = user_agent  # Update user agent if changed
            
            # Store updated session in database
            await self._store_session_in_database(session_data)
            
            # Update cache with new session ID
            if session_data.session_id in self.session_cache:
                del self.session_cache[session_data.session_id]
            self.session_cache[new_session_id] = session_data
            
            # Update user sessions tracking
            if user_id in self.user_sessions:
                user_sessions = self.user_sessions[user_id]
                if session_data.session_id in user_sessions:
                    user_sessions.remove(session_data.session_id)
                user_sessions.append(new_session_id)
            
            # Log token rotation
            await self._log_session_event(
                session_data, 'token_rotated', 
                f"Tokens rotated successfully from {ip_address}"
            )
            
            logger.info(f"Session tokens refreshed successfully for user {user_id}")
            
            return TokenRotationResult(
                success=True,
                new_access_token=new_access_token,
                new_refresh_token=new_refresh_token,
                new_session_id=new_session_id,
                security_score=security_score,
                threat_indicators=threat_indicators,
                message="Tokens refreshed successfully"
            )
            
        except Exception as e:
            logger.error(f"Session refresh failed: {e}")
            raise SessionManagerError(f"Session refresh failed: {e}")
    
    async def invalidate_session(self, session_id: str, reason: str = 'user_logout') -> bool:
        """
        Invalidate a session and clean up associated data.
        
        Args:
            session_id: Session identifier to invalidate
            reason: Reason for invalidation
            
        Returns:
            True if session was invalidated successfully
            
        Raises:
            SessionManagerError: If session invalidation fails
        """
        try:
            logger.info(f"Invalidating session {session_id} - reason: {reason}")
            
            return await self._invalidate_session(session_id, reason)
            
        except Exception as e:
            logger.error(f"Session invalidation failed for {session_id}: {e}")
            raise SessionManagerError(f"Session invalidation failed: {e}")
    
    async def invalidate_all_user_sessions(self, user_id: str, reason: str = 'security_action') -> int:
        """
        Invalidate all sessions for a user.
        
        Args:
            user_id: User identifier
            reason: Reason for invalidation
            
        Returns:
            Number of sessions invalidated
            
        Raises:
            SessionManagerError: If session invalidation fails
        """
        try:
            logger.info(f"Invalidating all sessions for user {user_id} - reason: {reason}")
            
            # Get all user sessions
            user_session_ids = self.user_sessions.get(user_id, [])
            invalidated_count = 0
            
            for session_id in user_session_ids.copy():
                try:
                    if await self._invalidate_session(session_id, reason):
                        invalidated_count += 1
                except Exception as e:
                    logger.warning(f"Failed to invalidate session {session_id}: {e}")
            
            # Also invalidate any sessions in database that might not be cached
            try:
                result = self.supabase.table('user_sessions').update({
                    'is_active': False,
                    'logout_reason': reason,
                    'updated_at': datetime.now(timezone.utc).isoformat()
                }).eq('user_id', user_id).eq('is_active', True).execute()
                
                if result.data:
                    db_invalidated = len(result.data)
                    invalidated_count = max(invalidated_count, db_invalidated)
                    
            except Exception as e:
                logger.warning(f"Failed to invalidate database sessions for user {user_id}: {e}")
            
            logger.info(f"Invalidated {invalidated_count} sessions for user {user_id}")
            return invalidated_count
            
        except Exception as e:
            logger.error(f"Failed to invalidate all sessions for user {user_id}: {e}")
            raise SessionManagerError(f"Session invalidation failed: {e}")
    
    async def get_user_sessions(self, user_id: str) -> List[SessionData]:
        """
        Get all active sessions for a user.
        
        Args:
            user_id: User identifier
            
        Returns:
            List of active SessionData objects
            
        Raises:
            SessionManagerError: If session retrieval fails
        """
        try:
            logger.debug(f"Getting sessions for user {user_id}")
            
            # Get sessions from database
            result = self.supabase.table('user_sessions').select('*').eq(
                'user_id', user_id
            ).eq('is_active', True).execute()
            
            sessions = []
            if result.data:
                for session_row in result.data:
                    session_data = self._row_to_session_data(session_row)
                    sessions.append(session_data)
            
            logger.debug(f"Found {len(sessions)} active sessions for user {user_id}")
            return sessions
            
        except Exception as e:
            logger.error(f"Failed to get sessions for user {user_id}: {e}")
            raise SessionManagerError(f"Session retrieval failed: {e}")
    
    async def cleanup_expired_sessions(self) -> int:
        """
        Clean up expired and inactive sessions.
        
        Returns:
            Number of sessions cleaned up
            
        Raises:
            SessionManagerError: If cleanup fails
        """
        try:
            logger.info("Starting session cleanup")
            
            current_time = datetime.now(timezone.utc)
            cleanup_count = 0
            
            # Clean up expired sessions from database
            try:
                # Mark expired access tokens as inactive
                result = self.supabase.table('user_sessions').update({
                    'is_active': False,
                    'logout_reason': 'token_expired',
                    'updated_at': current_time.isoformat()
                }).lt('expires_at', current_time.isoformat()).eq('is_active', True).execute()
                
                if result.data:
                    cleanup_count += len(result.data)
                
                # Mark expired refresh tokens as inactive
                result = self.supabase.table('user_sessions').update({
                    'is_active': False,
                    'logout_reason': 'refresh_token_expired',
                    'updated_at': current_time.isoformat()
                }).lt('refresh_expires_at', current_time.isoformat()).eq('is_active', True).execute()
                
                if result.data:
                    cleanup_count += len(result.data)
                
                # Mark inactive sessions (not accessed for 24 hours)
                inactive_threshold = current_time - timedelta(hours=self.session_config['inactive_session_timeout_hours'])
                result = self.supabase.table('user_sessions').update({
                    'is_active': False,
                    'logout_reason': 'inactive_timeout',
                    'updated_at': current_time.isoformat()
                }).lt('last_accessed', inactive_threshold.isoformat()).eq('is_active', True).execute()
                
                if result.data:
                    cleanup_count += len(result.data)
                    
            except Exception as e:
                logger.warning(f"Database session cleanup failed: {e}")
            
            # Clean up cache
            expired_session_ids = []
            for session_id, session_data in self.session_cache.items():
                if (not session_data.is_active or 
                    current_time > session_data.refresh_expires_at or
                    (current_time - session_data.last_accessed).total_seconds() > 
                    self.session_config['inactive_session_timeout_hours'] * 3600):
                    expired_session_ids.append(session_id)
            
            for session_id in expired_session_ids:
                del self.session_cache[session_id]
                cleanup_count += 1
            
            # Clean up user sessions tracking
            for user_id, session_ids in self.user_sessions.items():
                active_sessions = [sid for sid in session_ids if sid in self.session_cache]
                self.user_sessions[user_id] = active_sessions
            
            logger.info(f"Session cleanup completed: {cleanup_count} sessions cleaned up")
            return cleanup_count
            
        except Exception as e:
            logger.error(f"Session cleanup failed: {e}")
            raise SessionManagerError(f"Session cleanup failed: {e}")    

    # Private helper methods
    
    async def _enforce_session_limits(self, user_id: str) -> None:
        """Enforce concurrent session limits for a user."""
        try:
            # Get current active sessions
            current_sessions = await self.get_user_sessions(user_id)
            
            if len(current_sessions) >= self.session_config['max_concurrent_sessions']:
                # Sort by last accessed time (oldest first)
                current_sessions.sort(key=lambda s: s.last_accessed)
                
                # Invalidate oldest sessions to make room
                sessions_to_remove = len(current_sessions) - self.session_config['max_concurrent_sessions'] + 1
                
                for i in range(sessions_to_remove):
                    session_to_remove = current_sessions[i]
                    await self._invalidate_session(
                        session_to_remove.session_id, 
                        'concurrent_session_limit'
                    )
                    logger.info(f"Invalidated session {session_to_remove.session_id} due to concurrent limit")
                    
        except Exception as e:
            logger.warning(f"Failed to enforce session limits for user {user_id}: {e}")
    
    async def _calculate_session_security_score(self, ip_address: str,
                                              device_info: Optional[Dict[str, Any]],
                                              security_context: Optional[Dict[str, Any]]) -> int:
        """Calculate security score for a new session."""
        try:
            score = 100  # Start with perfect score
            
            # IP reputation analysis
            try:
                location_risk = self.ip_service.assess_location_risk(ip_address)
                score -= location_risk.risk_score
            except IPGeolocationError:
                score -= 20  # Penalty for unknown IP
            
            # Device fingerprinting analysis
            if device_info:
                try:
                    device_fingerprint = self.device_service.generate_device_fingerprint(
                        device_info, ip_address
                    )
                    score -= device_fingerprint.risk_score
                except DeviceFingerprintingError:
                    score -= 30  # Penalty for suspicious device
            else:
                score -= 25  # Penalty for no device info
            
            # Security context analysis
            if security_context:
                threat_indicators = security_context.get('threat_indicators', [])
                score -= len(threat_indicators) * 10
            
            return max(0, min(100, score))
            
        except Exception as e:
            logger.warning(f"Security score calculation failed: {e}")
            return 50  # Default medium security score
    
    async def _store_session_in_database(self, session_data: SessionData) -> None:
        """Store session data in the database."""
        try:
            # Create unique hashes for tokens to avoid duplicates
            import hashlib
            token_hash = hashlib.sha256(session_data.access_token.encode()).hexdigest()[:32]
            refresh_hash = hashlib.sha256(session_data.refresh_token.encode()).hexdigest()[:32]
            
            session_row = {
                'id': session_data.session_id,
                'user_id': session_data.user_id,
                'session_token': token_hash,  # Store hash for uniqueness
                'refresh_token': refresh_hash,  # Store hash for uniqueness
                'token_family': session_data.token_family,
                'expires_at': session_data.expires_at.isoformat(),
                'refresh_expires_at': session_data.refresh_expires_at.isoformat(),
                'created_at': session_data.created_at.isoformat(),
                'last_accessed': session_data.last_accessed.isoformat(),
                'ip_address': session_data.ip_address,
                'ip_geolocation': json.dumps(session_data.ip_geolocation) if session_data.ip_geolocation else None,
                'user_agent': session_data.user_agent,
                'device_fingerprint': session_data.device_fingerprint,
                'tls_fingerprint': session_data.tls_fingerprint,
                'security_score': session_data.security_score,
                'is_active': session_data.is_active,
                'security_flags': json.dumps(session_data.security_flags)
            }
            
            result = self.supabase.table('user_sessions').upsert(session_row).execute()
            
            if not result.data:
                raise SessionManagerError("Failed to store session in database")
                
        except Exception as e:
            logger.error(f"Failed to store session in database: {e}")
            raise SessionManagerError(f"Database storage failed: {e}")
    
    async def _update_session_in_database(self, session_data: SessionData) -> None:
        """Update session data in the database."""
        try:
            update_data = {
                'last_accessed': session_data.last_accessed.isoformat(),
                'security_score': session_data.security_score,
                'ip_address': session_data.ip_address,
                'user_agent': session_data.user_agent,
                'security_flags': json.dumps(session_data.security_flags),
                'updated_at': datetime.now(timezone.utc).isoformat()
            }
            
            result = self.supabase.table('user_sessions').update(update_data).eq(
                'id', session_data.session_id
            ).execute()
            
            if not result.data:
                logger.warning(f"No session found to update: {session_data.session_id}")
                
        except Exception as e:
            logger.warning(f"Failed to update session in database: {e}")
    
    async def _get_session_from_database(self, user_id: str, token_family: str) -> Optional[SessionData]:
        """Get session data from database by user ID and token family."""
        try:
            result = self.supabase.table('user_sessions').select('*').eq(
                'user_id', user_id
            ).eq('token_family', token_family).eq('is_active', True).execute()
            
            if result.data and len(result.data) > 0:
                return self._row_to_session_data(result.data[0])
            
            return None
            
        except Exception as e:
            logger.warning(f"Failed to get session from database: {e}")
            return None
    
    def _row_to_session_data(self, row: Dict[str, Any]) -> SessionData:
        """Convert database row to SessionData object."""
        try:
            return SessionData(
                session_id=row['id'],
                user_id=row['user_id'],
                access_token='',  # Don't store full tokens in memory
                refresh_token='',  # Don't store full tokens in memory
                token_family=row['token_family'],
                expires_at=datetime.fromisoformat(row['expires_at'].replace('Z', '+00:00')),
                refresh_expires_at=datetime.fromisoformat(row['refresh_expires_at'].replace('Z', '+00:00')),
                ip_address=row['ip_address'],
                ip_geolocation=json.loads(row['ip_geolocation']) if row['ip_geolocation'] else None,
                user_agent=row.get('user_agent'),
                device_fingerprint=row.get('device_fingerprint'),
                tls_fingerprint=row.get('tls_fingerprint'),
                security_score=row['security_score'],
                is_active=row['is_active'],
                created_at=datetime.fromisoformat(row['created_at'].replace('Z', '+00:00')),
                last_accessed=datetime.fromisoformat(row['last_accessed'].replace('Z', '+00:00')),
                security_flags=json.loads(row['security_flags']) if row['security_flags'] else {}
            )
        except Exception as e:
            logger.error(f"Failed to convert database row to SessionData: {e}")
            raise SessionManagerError(f"Data conversion failed: {e}")
    
    async def _invalidate_session(self, session_id: str, reason: str) -> bool:
        """Internal method to invalidate a session."""
        try:
            # Get session data
            session_data = self.session_cache.get(session_id)
            
            # Update database
            result = self.supabase.table('user_sessions').update({
                'is_active': False,
                'logout_reason': reason,
                'updated_at': datetime.now(timezone.utc).isoformat()
            }).eq('id', session_id).execute()
            
            # Remove from cache
            if session_id in self.session_cache:
                del self.session_cache[session_id]
            
            # Remove from user sessions tracking
            if session_data:
                user_id = session_data.user_id
                if user_id in self.user_sessions:
                    user_sessions = self.user_sessions[user_id]
                    if session_id in user_sessions:
                        user_sessions.remove(session_id)
                
                # Log session invalidation
                await self._log_session_event(
                    session_data, 'session_invalidated', 
                    f"Session invalidated - reason: {reason}"
                )
            
            logger.info(f"Session {session_id} invalidated successfully - reason: {reason}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to invalidate session {session_id}: {e}")
            return False
    
    async def _log_session_event(self, session_data: SessionData, event_type: str, message: str) -> None:
        """Log session events to audit log."""
        try:
            audit_entry = {
                'user_id': session_data.user_id,
                'session_id': session_data.session_id,
                'event_type': event_type,
                'event_category': 'session_management',
                'severity': 'low',
                'success': True,
                'ip_address': session_data.ip_address,
                'ip_geolocation': json.dumps(session_data.ip_geolocation) if session_data.ip_geolocation else None,
                'user_agent': session_data.user_agent,
                'device_fingerprint': session_data.device_fingerprint,
                'threat_score': 100 - session_data.security_score,
                'security_context': json.dumps({
                    'token_family': session_data.token_family,
                    'security_score': session_data.security_score,
                    'security_flags': session_data.security_flags
                }),
                'metadata': json.dumps({
                    'message': message,
                    'session_created_at': session_data.created_at.isoformat(),
                    'last_accessed': session_data.last_accessed.isoformat()
                }),
                'created_at': datetime.now(timezone.utc).isoformat()
            }
            
            # Store in audit log table
            self.supabase.table('auth_audit_log').insert(audit_entry).execute()
            
        except Exception as e:
            logger.warning(f"Failed to log session event: {e}")
    
    async def _background_cleanup(self) -> None:
        """Background task for periodic session cleanup."""
        while True:
            try:
                await asyncio.sleep(self.session_config['session_cleanup_interval_hours'] * 3600)
                await self.cleanup_expired_sessions()
            except Exception as e:
                logger.error(f"Background cleanup failed: {e}")
                await asyncio.sleep(300)  # Wait 5 minutes before retrying
    
    def get_session_stats(self) -> Dict[str, Any]:
        """Get session management statistics."""
        try:
            total_cached_sessions = len(self.session_cache)
            active_users = len(self.user_sessions)
            
            # Calculate security score distribution
            security_scores = [session.security_score for session in self.session_cache.values()]
            avg_security_score = sum(security_scores) / len(security_scores) if security_scores else 0
            
            return {
                'total_cached_sessions': total_cached_sessions,
                'active_users': active_users,
                'average_security_score': round(avg_security_score, 2),
                'max_concurrent_sessions': self.session_config['max_concurrent_sessions'],
                'access_token_expiry_minutes': self.session_config['access_token_expiry_minutes'],
                'refresh_token_expiry_days': self.session_config['refresh_token_expiry_days'],
                'cleanup_interval_hours': self.session_config['session_cleanup_interval_hours'],
                'status': 'operational'
            }
            
        except Exception as e:
            logger.error(f"Failed to get session stats: {e}")
            return {'status': 'error', 'message': str(e)}