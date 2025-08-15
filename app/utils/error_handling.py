"""
Comprehensive error handling system with security-first responses.

This module provides:
- Security-first error responses that prevent information disclosure
- Structured error logging with threat correlation
- Error classification and severity assessment
- Automated incident response for security events
- Compliance-ready error tracking and reporting
"""

import json
import traceback
from datetime import datetime
from typing import Dict, Any, Optional, List, Union
from enum import Enum
from dataclasses import dataclass, asdict
from uuid import uuid4

from fastapi import Request, HTTPException, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.utils.logging import get_service_logger, performance_metrics
from app.config import settings


class ErrorSeverity(Enum):
    """Error severity levels for security and operational classification."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ErrorCategory(Enum):
    """Error categories for classification and handling."""
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    VALIDATION = "validation"
    SECURITY = "security"
    RATE_LIMIT = "rate_limit"
    SERVICE = "service"
    DATABASE = "database"
    NETWORK = "network"
    CONFIGURATION = "configuration"
    UNKNOWN = "unknown"


@dataclass
class SecurityErrorContext:
    """Security context for error events."""
    correlation_id: str
    client_ip: str
    user_agent: str
    threat_score: int
    endpoint: str
    method: str
    timestamp: datetime
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    threat_indicators: List[str] = None
    
    def __post_init__(self):
        if self.threat_indicators is None:
            self.threat_indicators = []
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for logging."""
        data = asdict(self)
        data['timestamp'] = self.timestamp.isoformat()
        return data


class SecurityErrorResponse(BaseModel):
    """Security-first error response model."""
    
    error: bool = Field(default=True, description="Indicates this is an error response")
    error_code: str = Field(..., description="Internal error code for tracking")
    message: str = Field(..., description="Safe user-facing message")
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="Error timestamp")
    correlation_id: str = Field(..., description="Request correlation ID")
    
    # Optional fields for development/debugging (excluded in production)
    details: Optional[Dict[str, Any]] = Field(None, description="Additional error details")
    trace_id: Optional[str] = Field(None, description="Trace ID for debugging")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class ErrorHandler:
    """Comprehensive error handling service with security focus."""
    
    def __init__(self):
        self.logger = get_service_logger("error_handler")
        
        # Error code mappings for consistent responses
        self.error_codes = {
            # Authentication errors
            "AUTH_001": "Invalid credentials provided",
            "AUTH_002": "Account is temporarily locked",
            "AUTH_003": "Authentication token is invalid or expired",
            "AUTH_004": "Multi-factor authentication required",
            "AUTH_005": "Account verification required",
            
            # Authorization errors
            "AUTHZ_001": "Access denied for requested resource",
            "AUTHZ_002": "Insufficient permissions for this operation",
            "AUTHZ_003": "Session has expired, please login again",
            
            # Validation errors
            "VAL_001": "Invalid input data provided",
            "VAL_002": "Required field is missing",
            "VAL_003": "Input data exceeds maximum allowed size",
            "VAL_004": "Invalid data format or type",
            
            # Security errors
            "SEC_001": "Suspicious activity detected",
            "SEC_002": "Request blocked by security policy",
            "SEC_003": "Rate limit exceeded",
            "SEC_004": "Request signature validation failed",
            "SEC_005": "Potential security threat detected",
            
            # Service errors
            "SVC_001": "Service temporarily unavailable",
            "SVC_002": "External service communication failed",
            "SVC_003": "Database operation failed",
            "SVC_004": "Configuration error detected",
            
            # Generic errors
            "GEN_001": "An unexpected error occurred",
            "GEN_002": "Request could not be processed",
        }
        
        # Error severity mappings
        self.error_severities = {
            "AUTH_": ErrorSeverity.HIGH,
            "AUTHZ_": ErrorSeverity.HIGH,
            "SEC_": ErrorSeverity.CRITICAL,
            "VAL_": ErrorSeverity.LOW,
            "SVC_": ErrorSeverity.MEDIUM,
            "GEN_": ErrorSeverity.MEDIUM,
        }
        
        # HTTP status code mappings
        self.status_mappings = {
            "AUTH_": status.HTTP_401_UNAUTHORIZED,
            "AUTHZ_": status.HTTP_403_FORBIDDEN,
            "VAL_": status.HTTP_400_BAD_REQUEST,
            "SEC_": status.HTTP_429_TOO_MANY_REQUESTS,
            "SVC_": status.HTTP_503_SERVICE_UNAVAILABLE,
            "GEN_": status.HTTP_500_INTERNAL_SERVER_ERROR,
        }
    
    def create_security_error_response(
        self,
        error_code: str,
        request: Request,
        exception: Optional[Exception] = None,
        user_message: Optional[str] = None,
        additional_context: Optional[Dict[str, Any]] = None
    ) -> JSONResponse:
        """Create a security-first error response."""
        
        # Extract security context from request
        security_context = self._extract_security_context(request)
        
        # Determine error severity and category
        severity = self._get_error_severity(error_code)
        category = self._get_error_category(error_code)
        
        # Get safe user message
        safe_message = user_message or self.error_codes.get(error_code, "An error occurred")
        
        # Create error response
        error_response = SecurityErrorResponse(
            error_code=error_code,
            message=safe_message,
            correlation_id=security_context.correlation_id
        )
        
        # Add development details if not in production
        if not settings.is_production and exception:
            error_response.details = {
                "exception_type": type(exception).__name__,
                "exception_message": str(exception),
                "category": category.value,
                "severity": severity.value
            }
            
            if additional_context:
                error_response.details.update(additional_context)
        
        # Log the error with security context
        self._log_security_error(
            error_code=error_code,
            security_context=security_context,
            severity=severity,
            category=category,
            exception=exception,
            additional_context=additional_context
        )
        
        # Record error metrics
        self._record_error_metrics(error_code, category, severity, security_context)
        
        # Trigger security response if needed
        if severity in [ErrorSeverity.HIGH, ErrorSeverity.CRITICAL]:
            self._trigger_security_response(error_code, security_context, severity)
        
        # Determine HTTP status code
        http_status = self._get_http_status(error_code)
        
        return JSONResponse(
            status_code=http_status,
            content=json.loads(error_response.json(exclude_none=True)),
            headers={
                "X-Error-Code": error_code,
                "X-Correlation-ID": security_context.correlation_id,
                "X-Threat-Score": str(security_context.threat_score)
            }
        )
    
    def _extract_security_context(self, request: Request) -> SecurityErrorContext:
        """Extract security context from request."""
        # Try to get existing security context from middleware
        if hasattr(request.state, 'security_context'):
            middleware_context = request.state.security_context
            return SecurityErrorContext(
                correlation_id=middleware_context.correlation_id,
                client_ip=middleware_context.client_ip,
                user_agent=middleware_context.user_agent,
                threat_score=middleware_context.threat_score,
                endpoint=request.url.path,
                method=request.method,
                timestamp=datetime.utcnow()
            )
        
        # Fallback to extracting from request directly
        client_ip = self._get_client_ip(request)
        user_agent = request.headers.get("user-agent", "")
        correlation_id = request.headers.get("X-Correlation-ID", str(uuid4()))
        
        return SecurityErrorContext(
            correlation_id=correlation_id,
            client_ip=client_ip,
            user_agent=user_agent,
            threat_score=0,  # Default score
            endpoint=request.url.path,
            method=request.method,
            timestamp=datetime.utcnow()
        )
    
    def _get_client_ip(self, request: Request) -> str:
        """Extract client IP address from request."""
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip
        
        return request.client.host if request.client else "unknown"
    
    def _get_error_severity(self, error_code: str) -> ErrorSeverity:
        """Determine error severity from error code."""
        for prefix, severity in self.error_severities.items():
            if error_code.startswith(prefix):
                return severity
        return ErrorSeverity.MEDIUM
    
    def _get_error_category(self, error_code: str) -> ErrorCategory:
        """Determine error category from error code."""
        if error_code.startswith("AUTH_"):
            return ErrorCategory.AUTHENTICATION
        elif error_code.startswith("AUTHZ_"):
            return ErrorCategory.AUTHORIZATION
        elif error_code.startswith("VAL_"):
            return ErrorCategory.VALIDATION
        elif error_code.startswith("SEC_"):
            return ErrorCategory.SECURITY
        elif error_code.startswith("SVC_"):
            return ErrorCategory.SERVICE
        else:
            return ErrorCategory.UNKNOWN
    
    def _get_http_status(self, error_code: str) -> int:
        """Get HTTP status code for error code."""
        for prefix, status_code in self.status_mappings.items():
            if error_code.startswith(prefix):
                return status_code
        return status.HTTP_500_INTERNAL_SERVER_ERROR
    
    def _log_security_error(
        self,
        error_code: str,
        security_context: SecurityErrorContext,
        severity: ErrorSeverity,
        category: ErrorCategory,
        exception: Optional[Exception] = None,
        additional_context: Optional[Dict[str, Any]] = None
    ):
        """Log error with comprehensive security context."""
        
        log_data = {
            "error_code": error_code,
            "severity": severity.value,
            "category": category.value,
            "security_context": security_context.to_dict(),
            "endpoint": security_context.endpoint,
            "method": security_context.method,
            "client_ip": security_context.client_ip,
            "user_agent": security_context.user_agent,
            "threat_score": security_context.threat_score,
            "correlation_id": security_context.correlation_id
        }
        
        if exception:
            log_data.update({
                "exception_type": type(exception).__name__,
                "exception_message": str(exception),
                "stack_trace": traceback.format_exc() if not settings.is_production else None
            })
        
        if additional_context:
            log_data["additional_context"] = additional_context
        
        # Choose log level based on severity
        if severity == ErrorSeverity.CRITICAL:
            self.logger.critical(f"Critical security error: {error_code}", extra=log_data)
        elif severity == ErrorSeverity.HIGH:
            self.logger.error(f"High severity error: {error_code}", extra=log_data)
        elif severity == ErrorSeverity.MEDIUM:
            self.logger.warning(f"Medium severity error: {error_code}", extra=log_data)
        else:
            self.logger.info(f"Low severity error: {error_code}", extra=log_data)
    
    def _record_error_metrics(
        self,
        error_code: str,
        category: ErrorCategory,
        severity: ErrorSeverity,
        security_context: SecurityErrorContext
    ):
        """Record error metrics for monitoring."""
        
        tags = {
            "error_code": error_code,
            "category": category.value,
            "severity": severity.value,
            "endpoint": security_context.endpoint,
            "method": security_context.method,
            "threat_level": "high" if security_context.threat_score > 70 else "low"
        }
        
        # Record error counter
        performance_metrics.record_counter("api_errors_total", tags=tags)
        
        # Record security-specific metrics
        if category == ErrorCategory.SECURITY:
            performance_metrics.record_counter("security_errors_total", tags=tags)
        
        if severity in [ErrorSeverity.HIGH, ErrorSeverity.CRITICAL]:
            performance_metrics.record_counter("critical_errors_total", tags=tags)
    
    def _trigger_security_response(
        self,
        error_code: str,
        security_context: SecurityErrorContext,
        severity: ErrorSeverity
    ):
        """Trigger automated security response for high-severity errors."""
        
        # Log security incident
        self.logger.critical(
            f"Security incident triggered: {error_code}",
            extra={
                "incident_type": "automated_security_response",
                "error_code": error_code,
                "severity": severity.value,
                "security_context": security_context.to_dict(),
                "response_actions": ["logging", "monitoring", "alerting"]
            }
        )
        
        # Record security incident metrics
        performance_metrics.record_counter(
            "security_incidents_total",
            tags={
                "error_code": error_code,
                "severity": severity.value,
                "client_ip": security_context.client_ip
            }
        )
        
        # In a production environment, this would trigger:
        # - Security team notifications
        # - Automated IP blocking
        # - Enhanced monitoring
        # - Incident response workflows


# Global error handler instance
error_handler = ErrorHandler()


def create_error_response(
    error_code: str,
    request: Request,
    exception: Optional[Exception] = None,
    user_message: Optional[str] = None,
    additional_context: Optional[Dict[str, Any]] = None
) -> JSONResponse:
    """Convenience function to create error responses."""
    return error_handler.create_security_error_response(
        error_code=error_code,
        request=request,
        exception=exception,
        user_message=user_message,
        additional_context=additional_context
    )