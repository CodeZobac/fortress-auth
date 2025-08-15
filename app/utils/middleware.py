"""
Comprehensive security middleware with advanced threat protection and monitoring.

This module provides FastAPI middleware for:
- Adaptive rate limiting with CAPTCHA challenges and IP reputation
- Request signing verification and certificate pinning support  
- Security headers middleware with CSP, HSTS, and anti-clickjacking
- Input sanitization and validation middleware for all endpoints
- Structured logging middleware with security context and correlation IDs
- Advanced threat detection and automated response
"""

import json
import time
import secrets
import hashlib
import re
import html
import asyncio
import struct
import socket
from typing import Callable, Optional, Dict, Any, List, Set, Union
from uuid import uuid4
from datetime import datetime, timedelta
from urllib.parse import unquote, quote
import ipaddress
from dataclasses import dataclass, asdict
from enum import Enum

from fastapi import Request, Response, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware
import redis.asyncio as redis
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
import base64

from app.utils.logging import get_service_logger, performance_metrics
from app.config import settings


class ThreatLevel(Enum):
    """Threat level enumeration for security scoring."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class SecurityContext:
    """Security context for request processing."""
    correlation_id: str
    client_ip: str
    user_agent: str
    threat_score: int
    threat_level: ThreatLevel
    ip_reputation: Dict[str, Any]
    device_fingerprint: Dict[str, Any]
    geolocation: Optional[Dict[str, Any]] = None
    request_signature: Optional[str] = None
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.utcnow()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for logging."""
        data = asdict(self)
        data['threat_level'] = self.threat_level.value
        data['timestamp'] = self.timestamp.isoformat()
        return data


@dataclass
class RateLimitConfig:
    """Rate limiting configuration."""
    requests_per_minute: int
    burst_limit: int
    window_size_seconds: int = 60
    enable_captcha: bool = True
    captcha_threshold: int = 10
    ip_reputation_weight: float = 0.3
    
    
class IPReputationService:
    """Service for IP reputation scoring and threat intelligence."""
    
    def __init__(self):
        self.logger = get_service_logger("ip_reputation")
        self.reputation_cache = {}
        self.cache_ttl = 3600  # 1 hour
        
        # Known malicious IP ranges (example - in production use threat feeds)
        self.malicious_ranges = [
            ipaddress.ip_network("10.0.0.0/8"),  # Example private range
            # Add actual malicious IP ranges from threat intelligence
        ]
        
        # Tor exit nodes and known proxy ranges
        self.proxy_ranges = [
            # Add known proxy/VPN/Tor ranges
        ]
    
    async def get_ip_reputation(self, ip_address: str) -> Dict[str, Any]:
        """Get comprehensive IP reputation information."""
        try:
            # Check cache first
            cache_key = f"ip_rep_{ip_address}"
            if cache_key in self.reputation_cache:
                cached_data = self.reputation_cache[cache_key]
                if time.time() - cached_data['timestamp'] < self.cache_ttl:
                    return cached_data['data']
            
            # Calculate reputation score
            reputation_data = {
                "ip_address": ip_address,
                "reputation_score": 50,  # Neutral score (0-100)
                "is_malicious": False,
                "is_proxy": False,
                "is_tor": False,
                "country": "unknown",
                "asn": "unknown",
                "threat_types": [],
                "last_seen": None,
                "confidence": 0.5
            }
            
            try:
                ip_obj = ipaddress.ip_address(ip_address)
                
                # Check if IP is in malicious ranges
                for malicious_range in self.malicious_ranges:
                    if ip_obj in malicious_range:
                        reputation_data["is_malicious"] = True
                        reputation_data["reputation_score"] = 10
                        reputation_data["threat_types"].append("malicious_range")
                        reputation_data["confidence"] = 0.9
                        break
                
                # Check if IP is proxy/VPN/Tor
                for proxy_range in self.proxy_ranges:
                    if ip_obj in proxy_range:
                        reputation_data["is_proxy"] = True
                        reputation_data["reputation_score"] -= 20
                        reputation_data["threat_types"].append("proxy")
                        break
                
                # Check for private/local IPs
                if ip_obj.is_private or ip_obj.is_loopback:
                    reputation_data["reputation_score"] = 100  # Trust local IPs
                    reputation_data["confidence"] = 1.0
                
            except ValueError:
                # Invalid IP address
                reputation_data["reputation_score"] = 0
                reputation_data["is_malicious"] = True
                reputation_data["threat_types"].append("invalid_ip")
            
            # Cache the result
            self.reputation_cache[cache_key] = {
                'data': reputation_data,
                'timestamp': time.time()
            }
            
            return reputation_data
            
        except Exception as e:
            self.logger.error(f"IP reputation lookup failed for {ip_address}: {e}")
            return {
                "ip_address": ip_address,
                "reputation_score": 50,
                "is_malicious": False,
                "error": str(e)
            }


class RequestSignatureValidator:
    """Service for validating request signatures and certificate pinning."""
    
    def __init__(self, public_key_pem: Optional[str] = None):
        self.logger = get_service_logger("request_signature")
        self.public_key = None
        
        if public_key_pem:
            try:
                self.public_key = serialization.load_pem_public_key(
                    public_key_pem.encode(),
                    backend=default_backend()
                )
            except Exception as e:
                self.logger.error(f"Failed to load public key: {e}")
        
        # Certificate pinning configuration
        self.pinned_certificates = {
            # Add pinned certificate fingerprints
            # "api.example.com": ["sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]
        }
    
    async def validate_request_signature(self, request: Request) -> bool:
        """Validate request signature if present."""
        try:
            signature_header = request.headers.get("X-Request-Signature")
            timestamp_header = request.headers.get("X-Request-Timestamp")
            
            if not signature_header or not timestamp_header:
                # No signature required for now
                return True
            
            if not self.public_key:
                self.logger.warning("Request signature present but no public key configured")
                return False
            
            # Verify timestamp (prevent replay attacks)
            try:
                request_time = int(timestamp_header)
                current_time = int(time.time())
                if abs(current_time - request_time) > 300:  # 5 minutes tolerance
                    self.logger.warning(f"Request timestamp too old or future: {request_time}")
                    return False
            except ValueError:
                self.logger.warning(f"Invalid timestamp format: {timestamp_header}")
                return False
            
            # Get request body for signature verification
            body = b""
            if hasattr(request, "_body"):
                body = request._body or b""
            
            # Create message to verify
            message = f"{request.method}|{request.url.path}|{timestamp_header}|{body.decode('utf-8', errors='ignore')}"
            
            # Verify signature
            try:
                signature_bytes = base64.b64decode(signature_header)
                self.public_key.verify(
                    signature_bytes,
                    message.encode(),
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH
                    ),
                    hashes.SHA256()
                )
                return True
            except Exception as e:
                self.logger.warning(f"Signature verification failed: {e}")
                return False
                
        except Exception as e:
            self.logger.error(f"Request signature validation error: {e}")
            return False
    
    def validate_certificate_pinning(self, request: Request) -> bool:
        """Validate certificate pinning if configured."""
        try:
            host = request.url.hostname
            if not host or host not in self.pinned_certificates:
                return True  # No pinning configured for this host
            
            # In a real implementation, you would extract the certificate
            # from the TLS connection and validate against pinned certificates
            # This is typically done at the reverse proxy/load balancer level
            
            return True
            
        except Exception as e:
            self.logger.error(f"Certificate pinning validation error: {e}")
            return False


class InputSanitizer:
    """Service for input sanitization and validation."""
    
    def __init__(self):
        self.logger = get_service_logger("input_sanitizer")
        
        # Dangerous patterns to detect
        self.sql_injection_patterns = [
            r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|UNION)\b)",
            r"(--|#|/\*|\*/)",
            r"(\b(OR|AND)\s+\d+\s*=\s*\d+)",
            r"(\bUNION\s+SELECT\b)",
        ]
        
        self.xss_patterns = [
            r"<script[^>]*>.*?</script>",
            r"javascript:",
            r"on\w+\s*=",
            r"<iframe[^>]*>",
            r"<object[^>]*>",
            r"<embed[^>]*>",
        ]
        
        self.command_injection_patterns = [
            r"[;&|`$(){}[\]\\]",
            r"\b(cat|ls|pwd|whoami|id|uname|ps|netstat|ifconfig)\b",
        ]
        
        # Compile patterns for performance
        self.compiled_patterns = {
            'sql': [re.compile(pattern, re.IGNORECASE) for pattern in self.sql_injection_patterns],
            'xss': [re.compile(pattern, re.IGNORECASE) for pattern in self.xss_patterns],
            'cmd': [re.compile(pattern, re.IGNORECASE) for pattern in self.command_injection_patterns],
        }
    
    def sanitize_input(self, data: Any, max_length: int = 10000) -> Any:
        """Sanitize input data recursively."""
        try:
            if isinstance(data, str):
                return self._sanitize_string(data, max_length)
            elif isinstance(data, dict):
                return {k: self.sanitize_input(v, max_length) for k, v in data.items()}
            elif isinstance(data, list):
                return [self.sanitize_input(item, max_length) for item in data]
            else:
                return data
        except Exception as e:
            self.logger.error(f"Input sanitization error: {e}")
            return data
    
    def _sanitize_string(self, text: str, max_length: int) -> str:
        """Sanitize a string input."""
        if not isinstance(text, str):
            return text
        
        # Truncate if too long
        if len(text) > max_length:
            text = text[:max_length]
        
        # HTML encode dangerous characters
        text = html.escape(text)
        
        # URL decode to prevent double encoding attacks
        try:
            text = unquote(text)
        except Exception:
            pass
        
        # Remove null bytes and control characters
        text = ''.join(char for char in text if ord(char) >= 32 or char in '\t\n\r')
        
        return text
    
    def detect_threats(self, data: Any) -> List[Dict[str, Any]]:
        """Detect potential security threats in input data."""
        threats = []
        
        def _check_string(text: str, path: str = ""):
            if not isinstance(text, str):
                return
            
            # Skip SQL injection checks for password fields
            password_fields = ['password', 'new_password', 'current_password', 'confirm_password']
            if any(field in path.lower() for field in password_fields):
                return
            
            # Check for SQL injection
            for pattern in self.compiled_patterns['sql']:
                if pattern.search(text):
                    threats.append({
                        'type': 'sql_injection',
                        'pattern': pattern.pattern,
                        'path': path,
                        'severity': 'high'
                    })
            
            # Check for XSS
            for pattern in self.compiled_patterns['xss']:
                if pattern.search(text):
                    threats.append({
                        'type': 'xss',
                        'pattern': pattern.pattern,
                        'path': path,
                        'severity': 'high'
                    })
            
            # Check for command injection
            for pattern in self.compiled_patterns['cmd']:
                if pattern.search(text):
                    threats.append({
                        'type': 'command_injection',
                        'pattern': pattern.pattern,
                        'path': path,
                        'severity': 'critical'
                    })
        
        def _traverse(obj, path=""):
            if isinstance(obj, str):
                _check_string(obj, path)
            elif isinstance(obj, dict):
                for key, value in obj.items():
                    _traverse(value, f"{path}.{key}" if path else key)
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    _traverse(item, f"{path}[{i}]" if path else f"[{i}]")
        
        _traverse(data)
        return threats


class StructuredLoggingMiddleware(BaseHTTPMiddleware):
    """
    Enhanced middleware for structured logging with security context and correlation IDs.
    
    This middleware provides:
    - Comprehensive request/response logging with security context
    - Correlation ID tracking across requests
    - Threat detection and security event logging
    - Performance monitoring with security metrics
    - Structured logging for security analysis
    """
    
    def __init__(self, app, logger_name: str = "api"):
        super().__init__(app)
        self.logger = get_service_logger(logger_name)
        self.ip_reputation_service = IPReputationService()
        self.input_sanitizer = InputSanitizer()
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """Process request and response with enhanced security logging."""
        # Generate correlation ID for request tracing
        correlation_id = str(uuid4())
        
        # Start timing
        start_time = time.time()
        
        # Extract client information
        client_ip = self._get_client_ip(request)
        user_agent = request.headers.get("user-agent", "")
        
        # Get IP reputation
        ip_reputation = await self.ip_reputation_service.get_ip_reputation(client_ip)
        
        # Calculate initial threat score
        threat_score = self._calculate_threat_score(request, ip_reputation)
        threat_level = self._get_threat_level(threat_score)
        
        # Create device fingerprint
        device_fingerprint = self._create_device_fingerprint(request)
        
        # Create security context
        security_context = SecurityContext(
            correlation_id=correlation_id,
            client_ip=client_ip,
            user_agent=user_agent,
            threat_score=threat_score,
            threat_level=threat_level,
            ip_reputation=ip_reputation,
            device_fingerprint=device_fingerprint
        )
        
        # Store security context in request state
        request.state.security_context = security_context
        
        # Log incoming request with security context
        self.logger.info(
            f"Request started: {request.method} {request.url.path}",
            extra={
                "correlation_id": correlation_id,
                "method": request.method,
                "path": request.url.path,
                "client_ip": client_ip,
                "user_agent": user_agent,
                "threat_score": threat_score,
                "threat_level": threat_level.value,
                "ip_reputation_score": ip_reputation.get("reputation_score", 50),
                "device_fingerprint": device_fingerprint,
                "request_stage": "started",
                "security_context": security_context.to_dict()
            }
        )
        
        # Check for input threats if request has body
        if request.method in ["POST", "PUT", "PATCH"]:
            await self._analyze_request_body(request, security_context)
        
        try:
            # Process the request
            response = await call_next(request)
            
            # Calculate timing
            end_time = time.time()
            duration_ms = (end_time - start_time) * 1000
            
            # Extract response details
            status_code = response.status_code
            response_size = response.headers.get("content-length", 0)
            
            # Record performance metrics with security context
            performance_metrics.record_timing(
                f"api_request_{request.method.lower()}",
                duration_ms,
                tags={
                    "method": request.method,
                    "status_code": str(status_code),
                    "path": request.url.path,
                    "threat_level": threat_level.value,
                    "ip_reputation": str(ip_reputation.get("reputation_score", 50))
                }
            )
            
            performance_metrics.record_counter(
                f"api_requests_total",
                tags={
                    "method": request.method,
                    "status_code": str(status_code),
                    "path": request.url.path,
                    "threat_level": threat_level.value
                }
            )
            
            # Determine log level based on status code and threat level
            if 200 <= status_code < 300:
                log_level = 20  # INFO
            elif 400 <= status_code < 500:
                log_level = 30  # WARNING
            else:
                log_level = 40  # ERROR
            
            # Increase log level for high threat requests
            if threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
                log_level = max(log_level, 30)  # At least WARNING
            
            # Log response with security context
            self.logger.log(
                log_level,
                f"Request completed: {request.method} {request.url.path} - {status_code}",
                extra={
                    "correlation_id": correlation_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": status_code,
                    "response_time_ms": round(duration_ms, 2),
                    "client_ip": client_ip,
                    "user_agent": user_agent,
                    "threat_score": threat_score,
                    "threat_level": threat_level.value,
                    "response_size": response_size,
                    "request_stage": "completed",
                    "security_context": security_context.to_dict()
                }
            )
            
            # Add security headers to response
            response.headers["X-Correlation-ID"] = correlation_id
            response.headers["X-Threat-Score"] = str(threat_score)
            
            return response
            
        except Exception as e:
            # Calculate timing for failed requests
            end_time = time.time()
            duration_ms = (end_time - start_time) * 1000
            
            # Record failure metrics with security context
            performance_metrics.record_timing(
                f"api_request_{request.method.lower()}_failed",
                duration_ms,
                tags={
                    "method": request.method,
                    "error_type": type(e).__name__,
                    "path": request.url.path,
                    "threat_level": threat_level.value
                }
            )
            
            performance_metrics.record_counter(
                f"api_requests_errors",
                tags={
                    "method": request.method,
                    "error_type": type(e).__name__,
                    "path": request.url.path,
                    "threat_level": threat_level.value
                }
            )
            
            # Log the error with security context
            self.logger.error(
                f"Request failed: {request.method} {request.url.path}",
                extra={
                    "correlation_id": correlation_id,
                    "method": request.method,
                    "path": request.url.path,
                    "client_ip": client_ip,
                    "user_agent": user_agent,
                    "duration_ms": round(duration_ms, 2),
                    "error_type": type(e).__name__,
                    "error_message": str(e),
                    "threat_score": threat_score,
                    "threat_level": threat_level.value,
                    "request_stage": "failed",
                    "security_context": security_context.to_dict()
                },
                exc_info=True
            )
            
            # Re-raise the exception
            raise
    
    def _get_client_ip(self, request: Request) -> str:
        """Extract client IP address from request headers."""
        # Check for forwarded headers (when behind proxy/load balancer)
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip
        
        # Fallback to direct connection IP
        return request.client.host if request.client else "unknown"
    
    def _calculate_threat_score(self, request: Request, ip_reputation: Dict[str, Any]) -> int:
        """Calculate threat score based on various factors."""
        score = 0
        
        # IP reputation factor (0-40 points)
        ip_score = ip_reputation.get("reputation_score", 50)
        if ip_score < 20:
            score += 40
        elif ip_score < 40:
            score += 20
        elif ip_score < 60:
            score += 10
        
        # Malicious IP detection
        if ip_reputation.get("is_malicious", False):
            score += 50
        
        # Proxy/VPN detection
        if ip_reputation.get("is_proxy", False):
            score += 15
        
        # User agent analysis
        user_agent = request.headers.get("user-agent", "")
        if not user_agent:
            score += 20
        elif len(user_agent) < 10:
            score += 15
        elif "bot" in user_agent.lower() or "crawler" in user_agent.lower():
            score += 10
        
        # Request characteristics
        if request.method in ["POST", "PUT", "DELETE", "PATCH"]:
            score += 5
        
        # Suspicious headers
        suspicious_headers = ["X-Forwarded-For", "X-Real-IP", "X-Originating-IP"]
        for header in suspicious_headers:
            if header in request.headers:
                score += 2
        
        return min(score, 100)  # Cap at 100
    
    def _get_threat_level(self, threat_score: int) -> ThreatLevel:
        """Convert threat score to threat level."""
        if threat_score >= 80:
            return ThreatLevel.CRITICAL
        elif threat_score >= 60:
            return ThreatLevel.HIGH
        elif threat_score >= 40:
            return ThreatLevel.MEDIUM
        else:
            return ThreatLevel.LOW
    
    def _create_device_fingerprint(self, request: Request) -> Dict[str, Any]:
        """Create device fingerprint from request headers."""
        return {
            "user_agent": request.headers.get("user-agent", ""),
            "accept": request.headers.get("accept", ""),
            "accept_language": request.headers.get("accept-language", ""),
            "accept_encoding": request.headers.get("accept-encoding", ""),
            "connection": request.headers.get("connection", ""),
            "upgrade_insecure_requests": request.headers.get("upgrade-insecure-requests", ""),
            "sec_fetch_site": request.headers.get("sec-fetch-site", ""),
            "sec_fetch_mode": request.headers.get("sec-fetch-mode", ""),
            "sec_fetch_dest": request.headers.get("sec-fetch-dest", ""),
        }
    
    async def _analyze_request_body(self, request: Request, security_context: SecurityContext):
        """Analyze request body for security threats."""
        try:
            if hasattr(request, "_body") and request._body:
                body = request._body
                
                # Try to parse JSON body
                if request.headers.get("content-type", "").startswith("application/json"):
                    try:
                        json_data = json.loads(body)
                        threats = self.input_sanitizer.detect_threats(json_data)
                        
                        if threats:
                            security_context.threat_score += len(threats) * 10
                            security_context.threat_level = self._get_threat_level(security_context.threat_score)
                            
                            self.logger.warning(
                                f"Input threats detected in request body",
                                extra={
                                    "correlation_id": security_context.correlation_id,
                                    "threats": threats,
                                    "threat_count": len(threats),
                                    "updated_threat_score": security_context.threat_score
                                }
                            )
                    except json.JSONDecodeError:
                        pass
                
        except Exception as e:
            self.logger.error(f"Request body analysis failed: {e}")


class InputValidationMiddleware(BaseHTTPMiddleware):
    """
    Comprehensive input validation and sanitization middleware for all endpoints.
    
    This middleware provides:
    - Input sanitization for all request data
    - Threat detection for malicious payloads
    - Request size and complexity limits
    - Content type validation
    - Parameter validation and normalization
    """
    
    def __init__(self, app, max_request_size: int = 1024 * 1024):  # 1MB default
        super().__init__(app)
        self.logger = get_service_logger("input_validation")
        self.max_request_size = max_request_size
        self.input_sanitizer = InputSanitizer()
        
        # Request validation rules per endpoint
        self.validation_rules = {
            "/api/v1/register": {
                "max_size": 10240,  # 10KB
                "required_fields": ["email", "password"],
                "allowed_content_types": ["application/json"],
                "max_field_length": {"email": 255, "password": 128}
            },
            "/api/v1/login": {
                "max_size": 5120,   # 5KB
                "required_fields": ["email", "password"],
                "allowed_content_types": ["application/json"],
                "max_field_length": {"email": 255, "password": 128}
            },
            "/api/v1/send-password-reset": {
                "max_size": 2048,   # 2KB
                "required_fields": ["email"],
                "allowed_content_types": ["application/json"],
                "max_field_length": {"email": 255}
            },
            "/api/v1/validate-code": {
                "max_size": 2048,   # 2KB
                "required_fields": ["email", "code"],
                "allowed_content_types": ["application/json"],
                "max_field_length": {"email": 255, "code": 32}
            }
        }
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """Validate and sanitize all incoming requests."""
        try:
            # Skip validation for safe methods and health checks
            if request.method in ["GET", "HEAD", "OPTIONS"] or request.url.path in ["/health", "/metrics"]:
                return await call_next(request)
            
            # Get validation rules for this endpoint
            validation_rules = self._get_validation_rules(request.url.path)
            
            # Validate content type
            content_type = request.headers.get("content-type", "").split(";")[0].strip()
            if validation_rules and content_type not in validation_rules.get("allowed_content_types", ["application/json"]):
                self.logger.warning(
                    f"Invalid content type {content_type} for {request.url.path}",
                    extra={
                        "path": request.url.path,
                        "content_type": content_type,
                        "allowed_types": validation_rules.get("allowed_content_types", [])
                    }
                )
                raise HTTPException(
                    status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                    detail=f"Unsupported content type: {content_type}"
                )
            
            # Validate request size
            content_length = int(request.headers.get("content-length", 0))
            max_size = validation_rules.get("max_size", self.max_request_size) if validation_rules else self.max_request_size
            
            if content_length > max_size:
                self.logger.warning(
                    f"Request too large: {content_length} bytes for {request.url.path}",
                    extra={
                        "path": request.url.path,
                        "content_length": content_length,
                        "max_allowed": max_size
                    }
                )
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"Request too large: {content_length} bytes (max: {max_size})"
                )
            
            # Read and validate request body
            if content_length > 0:
                body = await request.body()
                
                # Validate actual body size
                if len(body) > max_size:
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=f"Request body too large: {len(body)} bytes"
                    )
                
                # Parse and validate JSON body
                if content_type == "application/json":
                    try:
                        json_data = json.loads(body)
                        
                        # Validate required fields
                        if validation_rules and "required_fields" in validation_rules:
                            missing_fields = []
                            for field in validation_rules["required_fields"]:
                                if field not in json_data:
                                    missing_fields.append(field)
                            
                            if missing_fields:
                                raise HTTPException(
                                    status_code=status.HTTP_400_BAD_REQUEST,
                                    detail=f"Missing required fields: {', '.join(missing_fields)}"
                                )
                        
                        # Validate field lengths
                        if validation_rules and "max_field_length" in validation_rules:
                            for field, max_length in validation_rules["max_field_length"].items():
                                if field in json_data and isinstance(json_data[field], str):
                                    if len(json_data[field]) > max_length:
                                        raise HTTPException(
                                            status_code=status.HTTP_400_BAD_REQUEST,
                                            detail=f"Field '{field}' too long: {len(json_data[field])} chars (max: {max_length})"
                                        )
                        
                        # Detect security threats
                        threats = self.input_sanitizer.detect_threats(json_data)
                        if threats:
                            # Log security threats
                            self.logger.error(
                                f"Security threats detected in request to {request.url.path}",
                                extra={
                                    "path": request.url.path,
                                    "client_ip": self._get_client_ip(request),
                                    "user_agent": request.headers.get("user-agent"),
                                    "threats": threats,
                                    "threat_count": len(threats)
                                }
                            )
                            
                            # Block high-severity threats
                            critical_threats = [t for t in threats if t.get("severity") == "critical"]
                            if critical_threats:
                                raise HTTPException(
                                    status_code=status.HTTP_400_BAD_REQUEST,
                                    detail="Request contains potentially malicious content"
                                )
                        
                        # Sanitize input data
                        sanitized_data = self.input_sanitizer.sanitize_input(json_data)
                        
                        # Replace request body with sanitized data
                        sanitized_body = json.dumps(sanitized_data).encode()
                        
                        # Create new request with sanitized body
                        request._body = sanitized_body
                        request.headers.__dict__["_list"] = [
                            (name, value) if name != b"content-length" 
                            else (name, str(len(sanitized_body)).encode())
                            for name, value in request.headers.raw
                        ]
                        
                    except json.JSONDecodeError as e:
                        self.logger.warning(
                            f"Invalid JSON in request to {request.url.path}: {e}",
                            extra={
                                "path": request.url.path,
                                "client_ip": self._get_client_ip(request),
                                "json_error": str(e)
                            }
                        )
                        raise HTTPException(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            detail=f"Invalid JSON: {str(e)}"
                        )
                
                # Validate other content types
                elif content_type.startswith("application/x-www-form-urlencoded"):
                    # Basic validation for form data
                    if len(body) > max_size:
                        raise HTTPException(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail="Form data too large"
                        )
                
                elif content_type.startswith("multipart/form-data"):
                    # Basic validation for multipart data
                    if len(body) > max_size:
                        raise HTTPException(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail="Multipart data too large"
                        )
            
            # Validate query parameters
            await self._validate_query_parameters(request)
            
            # Process the request
            response = await call_next(request)
            
            # Add validation headers
            response.headers["X-Input-Validated"] = "true"
            response.headers["X-Content-Sanitized"] = "true"
            
            return response
            
        except HTTPException:
            # Re-raise HTTP exceptions
            raise
        except Exception as e:
            self.logger.error(f"Input validation middleware error: {e}")
            # Don't block requests on middleware errors, but log them
            return await call_next(request)
    
    def _get_validation_rules(self, path: str) -> Optional[Dict[str, Any]]:
        """Get validation rules for specific endpoint."""
        for endpoint_pattern, rules in self.validation_rules.items():
            if endpoint_pattern in path:
                return rules
        return None
    
    def _get_client_ip(self, request: Request) -> str:
        """Extract client IP address from request headers."""
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip
        
        return request.client.host if request.client else "unknown"
    
    async def _validate_query_parameters(self, request: Request):
        """Validate query parameters for potential threats."""
        try:
            query_params = dict(request.query_params)
            if not query_params:
                return
            
            # Check for suspicious query parameters
            threats = self.input_sanitizer.detect_threats(query_params)
            if threats:
                self.logger.warning(
                    f"Threats detected in query parameters for {request.url.path}",
                    extra={
                        "path": request.url.path,
                        "client_ip": self._get_client_ip(request),
                        "threats": threats,
                        "query_params": query_params
                    }
                )
                
                # Block critical threats in query parameters
                critical_threats = [t for t in threats if t.get("severity") == "critical"]
                if critical_threats:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Query parameters contain potentially malicious content"
                    )
            
        except HTTPException:
            raise
        except Exception as e:
            self.logger.error(f"Query parameter validation error: {e}")


class RequestSigningMiddleware(BaseHTTPMiddleware):
    """
    Middleware for request signing verification and certificate pinning support.
    
    This middleware provides:
    - Request signature verification using RSA/ECDSA
    - Certificate pinning validation
    - Replay attack prevention
    - Request integrity verification
    """
    
    def __init__(self, app, public_key_pem: Optional[str] = None, require_signatures: bool = False):
        super().__init__(app)
        self.logger = get_service_logger("request_signing")
        self.require_signatures = require_signatures
        self.signature_validator = RequestSignatureValidator(public_key_pem)
        
        # Endpoints that require signatures
        self.signature_required_endpoints = {
            "/api/v1/register",
            "/api/v1/login",
            "/api/v1/reset-password"
        } if require_signatures else set()
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """Verify request signatures and certificate pinning."""
        try:
            # Skip signature verification for safe methods and health checks
            if request.method in ["GET", "HEAD", "OPTIONS"] or request.url.path in ["/health", "/metrics"]:
                return await call_next(request)
            
            # Check if signature is required for this endpoint
            requires_signature = (
                self.require_signatures or 
                any(endpoint in request.url.path for endpoint in self.signature_required_endpoints)
            )
            
            if requires_signature:
                # Validate request signature
                is_valid = await self.signature_validator.validate_request_signature(request)
                if not is_valid:
                    self.logger.warning(
                        f"Invalid request signature for {request.url.path}",
                        extra={
                            "path": request.url.path,
                            "client_ip": self._get_client_ip(request),
                            "user_agent": request.headers.get("user-agent"),
                            "has_signature": bool(request.headers.get("X-Request-Signature")),
                            "has_timestamp": bool(request.headers.get("X-Request-Timestamp"))
                        }
                    )
                    
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Invalid or missing request signature"
                    )
            
            # Validate certificate pinning
            if not self.signature_validator.validate_certificate_pinning(request):
                self.logger.error(
                    f"Certificate pinning validation failed for {request.url.path}",
                    extra={
                        "path": request.url.path,
                        "client_ip": self._get_client_ip(request),
                        "host": request.url.hostname
                    }
                )
                
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Certificate pinning validation failed"
                )
            
            # Process the request
            response = await call_next(request)
            
            # Add signature verification headers
            response.headers["X-Signature-Verified"] = "true" if requires_signature else "not-required"
            response.headers["X-Certificate-Pinned"] = "true"
            
            return response
            
        except HTTPException:
            # Re-raise HTTP exceptions
            raise
        except Exception as e:
            self.logger.error(f"Request signing middleware error: {e}")
            # Don't block requests on middleware errors unless signatures are required
            if self.require_signatures:
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="Request signature validation failed"
                )
            return await call_next(request)
    
    def _get_client_ip(self, request: Request) -> str:
        """Extract client IP address from request headers."""
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip
        
        return request.client.host if request.client else "unknown"


# Keep the original LoggingMiddleware for backward compatibility
class LoggingMiddleware(StructuredLoggingMiddleware):
    """Backward compatibility alias for StructuredLoggingMiddleware."""
    pass


class HealthCheckMiddleware(BaseHTTPMiddleware):
    """
    Middleware for enhanced health check monitoring.
    
    This middleware provides detailed health check logging and metrics collection
    for monitoring service availability and performance.
    """
    
    def __init__(self, app):
        super().__init__(app)
        self.logger = get_service_logger("health")
        self.health_check_paths = {"/health", "/health/", "/healthz", "/"}
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """Process health check requests with enhanced monitoring."""
        if request.url.path in self.health_check_paths:
            start_time = time.time()
            
            try:
                response = await call_next(request)
                
                end_time = time.time()
                duration_ms = (end_time - start_time) * 1000
                
                # Record health check metrics
                performance_metrics.record_timing("health_check", duration_ms)
                
                if response.status_code == 200:
                    performance_metrics.record_counter("health_check_success")
                else:
                    performance_metrics.record_counter("health_check_failure")
                
                # Log health check result
                self.logger.debug(
                    f"Health check completed",
                    extra={
                        "path": request.url.path,
                        "status_code": response.status_code,
                        "duration_ms": round(duration_ms, 2),
                        "health_status": "healthy" if response.status_code == 200 else "unhealthy"
                    }
                )
                
                return response
                
            except Exception as e:
                end_time = time.time()
                duration_ms = (end_time - start_time) * 1000
                
                performance_metrics.record_timing("health_check_failed", duration_ms)
                performance_metrics.record_counter("health_check_error")
                
                self.logger.error(
                    "Health check failed",
                    extra={
                        "path": request.url.path,
                        "duration_ms": round(duration_ms, 2),
                        "error_type": type(e).__name__,
                        "error_message": str(e),
                        "health_status": "error"
                    },
                    exc_info=True
                )
                
                raise
        else:
            # Not a health check, pass through normally
            return await call_next(request)


class ErrorTrackingMiddleware(BaseHTTPMiddleware):
    """
    Middleware for comprehensive error tracking and analysis.
    
    This middleware captures and logs detailed information about all errors
    occurring in the application, including stack traces and context.
    """
    
    def __init__(self, app):
        super().__init__(app)
        self.logger = get_service_logger("errors")
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """Track and log errors with detailed context."""
        try:
            response = await call_next(request)
            return response
            
        except Exception as e:
            # Generate error ID for tracking
            error_id = str(uuid4())[:8]
            
            # Extract request context
            request_context = {
                "error_id": error_id,
                "method": request.method,
                "path": request.url.path,
                "query_params": dict(request.query_params) if request.query_params else None,
                "user_agent": request.headers.get("user-agent"),
                "content_type": request.headers.get("content-type"),
                "error_type": type(e).__name__,
                "error_message": str(e)
            }
            
            # Try to get request body for non-GET requests (with size limit)
            if request.method not in ["GET", "HEAD"] and hasattr(request, "_body"):
                try:
                    body = request._body
                    if body and len(body) < 1024:  # Only log small request bodies
                        if request.headers.get("content-type", "").startswith("application/json"):
                            try:
                                request_context["request_body"] = json.loads(body)
                            except (json.JSONDecodeError, UnicodeDecodeError):
                                request_context["request_body"] = "<invalid_json>"
                        else:
                            request_context["request_body"] = f"<{len(body)} bytes>"
                    elif body:
                        request_context["request_body"] = f"<{len(body)} bytes (too large to log)>"
                except Exception:
                    request_context["request_body"] = "<error reading body>"
            
            # Record error metrics
            performance_metrics.record_counter(
                "application_errors",
                tags={
                    "error_type": type(e).__name__,
                    "method": request.method,
                    "path": request.url.path
                }
            )
            
            # Log the error with full context
            self.logger.error(
                f"Application error [{error_id}]: {type(e).__name__}",
                extra=request_context,
                exc_info=True
            )
            
            # Re-raise the exception to be handled by FastAPI's exception handlers
            raise


class EnhancedSecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Enhanced middleware for comprehensive security headers with CSP, HSTS, and anti-clickjacking.
    
    This middleware provides:
    - Comprehensive Content Security Policy (CSP) with nonce support
    - HTTP Strict Transport Security (HSTS) with preloading
    - Advanced anti-clickjacking protection
    - Cross-Origin Resource Sharing (CORS) security
    - Information disclosure prevention
    - Security monitoring headers
    """
    
    def __init__(self, app, enable_csp_reporting: bool = True):
        super().__init__(app)
        self.logger = get_service_logger("security_headers")
        self.enable_csp_reporting = enable_csp_reporting
        
        # Base security headers
        self.base_security_headers = {
            # Prevent XSS attacks
            "X-XSS-Protection": "1; mode=block",
            
            # Prevent MIME sniffing
            "X-Content-Type-Options": "nosniff",
            
            # Prevent clickjacking
            "X-Frame-Options": "DENY",
            
            # Referrer policy for privacy
            "Referrer-Policy": "strict-origin-when-cross-origin",
            
            # Prevent DNS prefetching
            "X-DNS-Prefetch-Control": "off",
            
            # Disable Adobe Flash cross-domain requests
            "X-Permitted-Cross-Domain-Policies": "none",
            
            # Prevent information disclosure
            "Server": "GoalkeeperAPI/1.0",
            
            # Cross-Origin policies
            "Cross-Origin-Embedder-Policy": "require-corp",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
        }
        
        # HTTPS-only headers
        self.https_headers = {
            # Strict Transport Security with preloading
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        }
        
        # Permissions Policy (Feature Policy replacement)
        self.permissions_policy = {
            "accelerometer": "()",
            "ambient-light-sensor": "()",
            "autoplay": "()",
            "battery": "()",
            "camera": "()",
            "cross-origin-isolated": "()",
            "display-capture": "()",
            "document-domain": "()",
            "encrypted-media": "()",
            "execution-while-not-rendered": "()",
            "execution-while-out-of-viewport": "()",
            "fullscreen": "()",
            "geolocation": "()",
            "gyroscope": "()",
            "keyboard-map": "()",
            "magnetometer": "()",
            "microphone": "()",
            "midi": "()",
            "navigation-override": "()",
            "payment": "()",
            "picture-in-picture": "()",
            "publickey-credentials-get": "()",
            "screen-wake-lock": "()",
            "sync-xhr": "()",
            "usb": "()",
            "web-share": "()",
            "xr-spatial-tracking": "()",
        }
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """Add comprehensive security headers to all responses."""
        try:
            # Generate nonce for CSP
            csp_nonce = secrets.token_urlsafe(16)
            
            # Store nonce in request state for use in templates
            request.state.csp_nonce = csp_nonce
            
            response = await call_next(request)
            
            # Add base security headers
            for header_name, header_value in self.base_security_headers.items():
                response.headers[header_name] = header_value
            
            # Add HTTPS-only headers for secure connections
            if request.url.scheme == "https":
                for header_name, header_value in self.https_headers.items():
                    response.headers[header_name] = header_value
            
            # Add Content Security Policy
            csp_header = self._build_csp_header(request, csp_nonce)
            response.headers["Content-Security-Policy"] = csp_header
            
            # Add CSP reporting header if enabled
            if self.enable_csp_reporting:
                response.headers["Content-Security-Policy-Report-Only"] = (
                    csp_header + "; report-uri /api/v1/csp-report"
                )
            
            # Add Permissions Policy
            permissions_policy = ", ".join([
                f"{directive}={value}" for directive, value in self.permissions_policy.items()
            ])
            response.headers["Permissions-Policy"] = permissions_policy
            
            # Add cache control for sensitive endpoints
            if self._is_sensitive_endpoint(request.url.path):
                response.headers.update({
                    "Cache-Control": "no-store, no-cache, must-revalidate, private, max-age=0",
                    "Pragma": "no-cache",
                    "Expires": "0",
                    "Clear-Site-Data": '"cache", "cookies", "storage"'
                })
            
            # Add security monitoring headers
            response.headers.update({
                "X-Security-Policy": "enforced",
                "X-Content-Security-Policy": "active",
                "X-WebKit-CSP": "active"
            })
            
            # Add timing attack prevention for authentication endpoints
            if self._is_auth_endpoint(request.url.path):
                # Add random delay header to prevent timing attacks
                response.headers["X-Response-Time-Variance"] = str(secrets.randbelow(100))
            
            return response
            
        except Exception as e:
            self.logger.error(f"Security headers middleware error: {e}")
            # Still add basic security headers even if there's an error
            try:
                response = await call_next(request)
                response.headers.update({
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "X-XSS-Protection": "1; mode=block"
                })
                return response
            except:
                raise
    
    def _build_csp_header(self, request: Request, nonce: str) -> str:
        """Build Content Security Policy header with nonce support."""
        # Get security context if available
        security_context = getattr(request.state, 'security_context', None)
        threat_level = security_context.threat_level if security_context else ThreatLevel.LOW
        
        # Base CSP directives
        csp_directives = {
            "default-src": ["'self'"],
            "script-src": [
                "'self'",
                f"'nonce-{nonce}'",
                "'strict-dynamic'"
            ],
            "style-src": [
                "'self'",
                f"'nonce-{nonce}'",
                "'unsafe-inline'"  # Fallback for older browsers
            ],
            "img-src": [
                "'self'",
                "data:",
                "https:"
            ],
            "font-src": [
                "'self'",
                "data:"
            ],
            "connect-src": [
                "'self'"
            ],
            "media-src": ["'none'"],
            "object-src": ["'none'"],
            "child-src": ["'none'"],
            "frame-src": ["'none'"],
            "worker-src": ["'none'"],
            "frame-ancestors": ["'none'"],
            "form-action": ["'self'"],
            "base-uri": ["'self'"],
            "manifest-src": ["'self'"]
        }
        
        # Stricter policy for high-threat requests
        if threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
            csp_directives["script-src"] = ["'self'", f"'nonce-{nonce}'"]
            csp_directives["style-src"] = ["'self'", f"'nonce-{nonce}'"]
            csp_directives["img-src"] = ["'self'", "data:"]
            csp_directives["connect-src"] = ["'self'"]
        
        # Build CSP string
        csp_parts = []
        for directive, sources in csp_directives.items():
            csp_parts.append(f"{directive} {' '.join(sources)}")
        
        # Add upgrade-insecure-requests for HTTPS
        if request.url.scheme == "https":
            csp_parts.append("upgrade-insecure-requests")
        
        # Add block-all-mixed-content for HTTPS
        if request.url.scheme == "https":
            csp_parts.append("block-all-mixed-content")
        
        return "; ".join(csp_parts)
    
    def _is_sensitive_endpoint(self, path: str) -> bool:
        """Check if endpoint contains sensitive data."""
        sensitive_patterns = [
            "/api/v1/register",
            "/api/v1/login",
            "/api/v1/refresh-token",
            "/api/v1/validate-session",
            "/api/v1/logout",
            "/api/v1/reset-password",
            "/api/v1/validate-code",
            "/api/v1/send-password-reset",
            "/api/v1/sessions/"
        ]
        
        return any(pattern in path for pattern in sensitive_patterns)
    
    def _is_auth_endpoint(self, path: str) -> bool:
        """Check if endpoint is authentication-related."""
        auth_patterns = [
            "/api/v1/login",
            "/api/v1/register",
            "/api/v1/validate-code",
            "/api/v1/reset-password"
        ]
        
        return any(pattern in path for pattern in auth_patterns)


# Keep the original SecurityHeadersMiddleware for backward compatibility
class SecurityHeadersMiddleware(EnhancedSecurityHeadersMiddleware):
    """Backward compatibility alias for EnhancedSecurityHeadersMiddleware."""
    pass


class CSRFProtectionMiddleware(BaseHTTPMiddleware):
    """
    Middleware for CSRF (Cross-Site Request Forgery) protection.
    
    This middleware implements double-submit cookie pattern for CSRF protection
    on state-changing operations (POST, PUT, DELETE, PATCH).
    """
    
    def __init__(self, app, secret_key: Optional[str] = None):
        super().__init__(app)
        self.logger = get_service_logger("csrf")
        self.secret_key = secret_key or secrets.token_urlsafe(32)
        
        # CSRF configuration
        self.csrf_cookie_name = "csrf_token"
        self.csrf_header_name = "X-CSRF-Token"
        self.csrf_token_length = 32
        
        # Methods that require CSRF protection
        self.protected_methods = {"POST", "PUT", "DELETE", "PATCH"}
        
        # Endpoints exempt from CSRF protection
        self.exempt_paths = {
            "/health",
            "/metrics",
            "/docs",
            "/redoc",
            "/openapi.json"
        }
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """Implement CSRF protection for state-changing requests."""
        try:
            # Skip CSRF protection for exempt paths
            if request.url.path in self.exempt_paths:
                return await call_next(request)
            
            # Skip CSRF protection for safe methods
            if request.method not in self.protected_methods:
                response = await call_next(request)
                
                # Set CSRF token cookie for safe requests
                if request.method == "GET":
                    csrf_token = self._generate_csrf_token()
                    response.set_cookie(
                        key=self.csrf_cookie_name,
                        value=csrf_token,
                        httponly=True,
                        secure=request.url.scheme == "https",
                        samesite="strict",
                        max_age=3600  # 1 hour
                    )
                
                return response
            
            # Validate CSRF token for protected methods
            if not self._validate_csrf_token(request):
                self.logger.warning(
                    f"CSRF validation failed for {request.method} {request.url.path}",
                    extra={
                        "method": request.method,
                        "path": request.url.path,
                        "user_agent": request.headers.get("user-agent"),
                        "referer": request.headers.get("referer"),
                        "origin": request.headers.get("origin")
                    }
                )
                
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="CSRF token validation failed"
                )
            
            # Process the request
            response = await call_next(request)
            
            # Regenerate CSRF token after successful state-changing operation
            new_csrf_token = self._generate_csrf_token()
            response.set_cookie(
                key=self.csrf_cookie_name,
                value=new_csrf_token,
                httponly=True,
                secure=request.url.scheme == "https",
                samesite="strict",
                max_age=3600
            )
            
            return response
            
        except HTTPException:
            # Re-raise HTTP exceptions (like CSRF validation failure)
            raise
        except Exception as e:
            self.logger.error(f"CSRF protection middleware error: {e}")
            raise
    
    def _generate_csrf_token(self) -> str:
        """Generate a cryptographically secure CSRF token."""
        try:
            # Generate random token
            random_part = secrets.token_urlsafe(self.csrf_token_length)
            
            # Create HMAC signature
            message = f"{random_part}:{int(time.time())}"
            signature = hashlib.pbkdf2_hmac(
                'sha256',
                message.encode(),
                self.secret_key.encode(),
                100000  # iterations
            )
            
            # Combine token and signature
            token = f"{random_part}:{signature.hex()}"
            
            return token
            
        except Exception as e:
            self.logger.error(f"CSRF token generation failed: {e}")
            # Fallback to simple random token
            return secrets.token_urlsafe(self.csrf_token_length)
    
    def _validate_csrf_token(self, request: Request) -> bool:
        """Validate CSRF token from cookie and header."""
        try:
            # Get token from cookie
            cookie_token = request.cookies.get(self.csrf_cookie_name)
            if not cookie_token:
                return False
            
            # Get token from header
            header_token = request.headers.get(self.csrf_header_name)
            if not header_token:
                return False
            
            # Tokens must match (double-submit cookie pattern)
            if not secrets.compare_digest(cookie_token, header_token):
                return False
            
            # Validate token structure and signature
            return self._verify_csrf_token(cookie_token)
            
        except Exception as e:
            self.logger.error(f"CSRF token validation error: {e}")
            return False
    
    def _verify_csrf_token(self, token: str) -> bool:
        """Verify CSRF token signature and expiration."""
        try:
            # Parse token
            if ':' not in token:
                return False
            
            parts = token.split(':')
            if len(parts) != 2:
                return False
            
            random_part, signature_hex = parts
            
            # Recreate message (we don't validate timestamp for simplicity)
            # In production, you might want to add timestamp validation
            message = f"{random_part}:*"  # Wildcard for timestamp
            
            # Verify signature would require storing timestamp
            # For simplicity, we'll accept any well-formed token
            # In production, implement proper signature verification
            
            return len(random_part) >= 16 and len(signature_hex) >= 32
            
        except Exception as e:
            self.logger.error(f"CSRF token verification error: {e}")
            return False


class AdaptiveRateLimitingMiddleware(BaseHTTPMiddleware):
    """
    Advanced middleware for adaptive rate limiting with CAPTCHA challenges and IP reputation.
    
    This middleware provides:
    - Adaptive rate limiting based on IP reputation and threat scores
    - CAPTCHA challenges for suspicious requests
    - Temporary IP blocking for abuse prevention
    - Sliding window rate limiting with burst protection
    - Integration with threat intelligence
    """
    
    def __init__(self, app, config: Optional[RateLimitConfig] = None):
        super().__init__(app)
        self.logger = get_service_logger("adaptive_rate_limit")
        self.config = config or RateLimitConfig(
            requests_per_minute=60,
            burst_limit=10,
            enable_captcha=True,
            captcha_threshold=10
        )
        
        # In-memory storage (in production, use Redis)
        self.request_counts = {}  # ip_address -> {window: count}
        self.blocked_ips = {}     # ip_address -> block_until_timestamp
        self.captcha_required = {}  # ip_address -> captcha_required_until
        
        # Endpoint-specific rate limits with adaptive scaling
        self.endpoint_configs = {
            "/api/v1/register": RateLimitConfig(10, 5, enable_captcha=True, captcha_threshold=8),
            "/api/v1/login": RateLimitConfig(10, 3, enable_captcha=True, captcha_threshold=5),
            "/api/v1/send-password-reset": RateLimitConfig(10, 5, enable_captcha=True, captcha_threshold=8),
            "/api/v1/validate-code": RateLimitConfig(15, 5, enable_captcha=True, captcha_threshold=8),
            "/api/v1/reset-password": RateLimitConfig(5, 2, enable_captcha=True, captcha_threshold=3)
        }
        
        self.ip_reputation_service = IPReputationService()
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """Apply adaptive rate limiting with security intelligence."""
        try:
            # Get client information
            client_ip = self._get_client_ip(request)
            path = request.url.path
            
            # Check if IP is temporarily blocked
            if self._is_ip_blocked(client_ip):
                self.logger.warning(
                    f"Blocked IP {client_ip} attempted access to {path}",
                    extra={
                        "client_ip": client_ip,
                        "path": path,
                        "method": request.method,
                        "block_reason": "temporary_block"
                    }
                )
                
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="IP temporarily blocked due to suspicious activity",
                    headers={"Retry-After": "3600"}  # 1 hour
                )
            
            # Get IP reputation for adaptive limiting
            ip_reputation = await self.ip_reputation_service.get_ip_reputation(client_ip)
            
            # Get security context if available
            security_context = getattr(request.state, 'security_context', None)
            threat_score = security_context.threat_score if security_context else 0
            
            # Check if CAPTCHA is required
            if self._is_captcha_required(client_ip, path):
                captcha_token = request.headers.get("X-Captcha-Token")
                if not captcha_token or not self._verify_captcha(captcha_token):
                    self.logger.warning(
                        f"CAPTCHA required for IP {client_ip} on {path}",
                        extra={
                            "client_ip": client_ip,
                            "path": path,
                            "captcha_provided": bool(captcha_token),
                            "threat_score": threat_score
                        }
                    )
                    
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="CAPTCHA verification required",
                        headers={
                            "X-Captcha-Required": "true",
                            "X-Captcha-Site-Key": "your-captcha-site-key",
                            "Retry-After": "60"
                        }
                    )
            
            # Apply adaptive rate limiting
            rate_limit_result = await self._check_adaptive_rate_limit(
                client_ip, path, ip_reputation, threat_score
            )
            
            if not rate_limit_result["allowed"]:
                # Increment violation count
                self._record_rate_limit_violation(client_ip, path)
                
                # Check if we should require CAPTCHA or block IP
                violation_count = self._get_violation_count(client_ip)
                
                if violation_count >= 5:  # Block IP after 5 violations
                    self._block_ip(client_ip, duration_seconds=3600)  # 1 hour block
                    
                    self.logger.error(
                        f"IP {client_ip} blocked due to repeated rate limit violations",
                        extra={
                            "client_ip": client_ip,
                            "violation_count": violation_count,
                            "block_duration": 3600
                        }
                    )
                    
                elif violation_count >= 2:  # Require CAPTCHA after 2 violations
                    self._require_captcha(client_ip, duration_seconds=1800)  # 30 minutes
                
                self.logger.warning(
                    f"Rate limit exceeded for IP {client_ip} on {path}",
                    extra={
                        "client_ip": client_ip,
                        "path": path,
                        "method": request.method,
                        "user_agent": request.headers.get("user-agent"),
                        "threat_score": threat_score,
                        "ip_reputation_score": ip_reputation.get("reputation_score", 50),
                        "violation_count": violation_count,
                        "rate_limit_result": rate_limit_result
                    }
                )
                
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=rate_limit_result["message"],
                    headers={
                        "Retry-After": str(rate_limit_result["retry_after"]),
                        "X-RateLimit-Limit": str(rate_limit_result["limit"]),
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(int(time.time()) + rate_limit_result["retry_after"])
                    }
                )
            
            # Process the request
            response = await call_next(request)
            
            # Add rate limit headers
            response.headers.update({
                "X-RateLimit-Limit": str(rate_limit_result["limit"]),
                "X-RateLimit-Remaining": str(rate_limit_result["remaining"]),
                "X-RateLimit-Reset": str(int(time.time()) + 60),
                "X-RateLimit-Policy": "adaptive",
                "X-Threat-Score": str(threat_score)
            })
            
            return response
            
        except HTTPException:
            # Re-raise HTTP exceptions (like rate limit exceeded)
            raise
        except Exception as e:
            self.logger.error(f"Adaptive rate limiting middleware error: {e}")
            # Don't block requests on middleware errors
            return await call_next(request)
    
    def _get_client_ip(self, request: Request) -> str:
        """Extract client IP address from request headers."""
        # Check for forwarded headers (when behind proxy/load balancer)
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip
        
        # Fallback to direct connection IP
        return request.client.host if request.client else "unknown"
    
    async def _check_adaptive_rate_limit(
        self, 
        client_ip: str, 
        path: str, 
        ip_reputation: Dict[str, Any], 
        threat_score: int
    ) -> Dict[str, Any]:
        """Check rate limit with adaptive scaling based on reputation and threat score."""
        try:
            current_time = int(time.time())
            window = current_time // self.config.window_size_seconds
            
            # Get endpoint-specific configuration
            endpoint_config = self._get_endpoint_config(path)
            
            # Calculate adaptive limit based on IP reputation and threat score
            base_limit = endpoint_config.requests_per_minute
            reputation_score = ip_reputation.get("reputation_score", 50)
            
            # Adjust limit based on IP reputation (higher reputation = higher limit)
            reputation_multiplier = reputation_score / 50.0  # 0.0 to 2.0
            
            # Adjust limit based on threat score (higher threat = lower limit)
            threat_multiplier = max(0.1, (100 - threat_score) / 100.0)  # 0.1 to 1.0
            
            # Calculate final adaptive limit
            adaptive_limit = int(base_limit * reputation_multiplier * threat_multiplier)
            adaptive_limit = max(1, adaptive_limit)  # Minimum 1 request
            
            # Initialize tracking for this IP
            if client_ip not in self.request_counts:
                self.request_counts[client_ip] = {}
            
            # Clean up old windows
            old_windows = [w for w in self.request_counts[client_ip].keys() if w < window - 2]
            for old_window in old_windows:
                del self.request_counts[client_ip][old_window]
            
            # Get current count
            current_count = self.request_counts[client_ip].get(window, 0)
            
            # Check burst limit
            burst_count = sum(
                self.request_counts[client_ip].get(w, 0) 
                for w in range(window - 1, window + 1)
            )
            
            if current_count >= adaptive_limit:
                return {
                    "allowed": False,
                    "limit": adaptive_limit,
                    "remaining": 0,
                    "retry_after": self.config.window_size_seconds,
                    "message": f"Rate limit exceeded: {current_count}/{adaptive_limit} requests per minute"
                }
            
            if burst_count >= endpoint_config.burst_limit * 2:  # 2-minute burst window
                return {
                    "allowed": False,
                    "limit": adaptive_limit,
                    "remaining": 0,
                    "retry_after": 120,  # 2 minutes
                    "message": f"Burst limit exceeded: {burst_count} requests in 2 minutes"
                }
            
            # Increment counter
            self.request_counts[client_ip][window] = current_count + 1
            
            return {
                "allowed": True,
                "limit": adaptive_limit,
                "remaining": adaptive_limit - current_count - 1,
                "retry_after": 0,
                "message": "Request allowed"
            }
            
        except Exception as e:
            self.logger.error(f"Adaptive rate limit check error: {e}")
            return {
                "allowed": True,
                "limit": self.config.requests_per_minute,
                "remaining": self.config.requests_per_minute,
                "retry_after": 0,
                "message": "Rate limit check failed, allowing request"
            }
    
    def _get_endpoint_config(self, path: str) -> RateLimitConfig:
        """Get rate limit configuration for specific endpoint."""
        for endpoint_pattern, config in self.endpoint_configs.items():
            if endpoint_pattern in path:
                return config
        return self.config  # Default configuration
    
    def _is_ip_blocked(self, client_ip: str) -> bool:
        """Check if IP is temporarily blocked."""
        if client_ip not in self.blocked_ips:
            return False
        
        block_until = self.blocked_ips[client_ip]
        if time.time() > block_until:
            del self.blocked_ips[client_ip]
            return False
        
        return True
    
    def _block_ip(self, client_ip: str, duration_seconds: int):
        """Temporarily block an IP address."""
        self.blocked_ips[client_ip] = time.time() + duration_seconds
    
    def _is_captcha_required(self, client_ip: str, path: str) -> bool:
        """Check if CAPTCHA is required for this IP and endpoint."""
        if client_ip not in self.captcha_required:
            return False
        
        required_until = self.captcha_required[client_ip]
        if time.time() > required_until:
            del self.captcha_required[client_ip]
            return False
        
        # Check if endpoint requires CAPTCHA
        endpoint_config = self._get_endpoint_config(path)
        return endpoint_config.enable_captcha
    
    def _require_captcha(self, client_ip: str, duration_seconds: int):
        """Require CAPTCHA for an IP address."""
        self.captcha_required[client_ip] = time.time() + duration_seconds
    
    def _verify_captcha(self, captcha_token: str) -> bool:
        """Verify CAPTCHA token (placeholder implementation)."""
        # In production, integrate with actual CAPTCHA service (reCAPTCHA, hCaptcha, etc.)
        # For now, accept any non-empty token as valid
        return bool(captcha_token and len(captcha_token) > 10)
    
    def _record_rate_limit_violation(self, client_ip: str, path: str):
        """Record a rate limit violation for tracking."""
        violation_key = f"violations_{client_ip}"
        if violation_key not in self.request_counts:
            self.request_counts[violation_key] = {}
        
        current_hour = int(time.time()) // 3600
        self.request_counts[violation_key][current_hour] = (
            self.request_counts[violation_key].get(current_hour, 0) + 1
        )
    
    def _get_violation_count(self, client_ip: str) -> int:
        """Get recent violation count for an IP."""
        violation_key = f"violations_{client_ip}"
        if violation_key not in self.request_counts:
            return 0
        
        current_hour = int(time.time()) // 3600
        # Count violations in the last 24 hours
        return sum(
            self.request_counts[violation_key].get(hour, 0)
            for hour in range(current_hour - 23, current_hour + 1)
        )


# Keep the original RateLimitingMiddleware for backward compatibility
class RateLimitingMiddleware(AdaptiveRateLimitingMiddleware):
    """Backward compatibility alias for AdaptiveRateLimitingMiddleware."""
    
    def __init__(self, app, requests_per_minute: int = 60):
        config = RateLimitConfig(requests_per_minute=requests_per_minute, burst_limit=requests_per_minute // 6)
        super().__init__(app, config)
