"""
Main entry point for the Goalkeeper Email Service.

This module provides the FastAPI application for handling email operations
via Azure Communication Services with comprehensive logging and monitoring.
"""

import json
import logging
from datetime import datetime
from typing import Dict, Any

from fastapi import FastAPI, HTTPException, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from app.config import settings
from app.models.requests import EmailRequest, CodeValidationRequest, PasswordResetRequest, PasswordResetRequestRequest, PasswordResetConfirmRequest, UserRegistrationRequest, UserLoginRequest, TokenRefreshRequest, SessionValidationRequest, LogoutRequest, ProfileUpdateRequest, EmailChangeRequest, EmailChangeConfirmRequest, AccountDeletionRequest
from app.models.responses import EmailResponse, CodeValidationResponse, PasswordResetResponse, PasswordResetRequestResponse, PasswordResetConfirmResponse, HealthResponse, ErrorResponse, UserRegistrationResponse, UserLoginResponse, TokenRefreshResponse, SessionValidationResponse, LogoutResponse, UserSessionsResponse, ProfileResponse, ProfileUpdateResponse, EmailChangeResponse, EmailChangeConfirmResponse, AccountDeletionResponse
from app.api.router import configure_api_router
from app.services.email_service import EmailService, EmailServiceError
from app.services.auth_code_service import AuthCodeService, AuthCodeServiceError
from app.services.crypto_service import CryptoService, CryptoServiceError
from app.services.password_security_service import PasswordSecurityService, PasswordSecurityError
from app.services.device_fingerprinting_service import DeviceFingerprintingService, DeviceFingerprintingError
from app.services.ip_geolocation_service import IPGeolocationService, IPGeolocationError
from app.services.auth_service import AuthService, AuthServiceError
from app.services.session_manager import SessionManager, SessionManagerError
from app.services.profile_service import ProfileService, ProfileServiceError
from app.services.db_security_service import DatabaseSecurityService
from app.services.audit_logger import AuditLogger
from supabase import create_client, Client
from app.utils.logging import configure_logging, get_service_logger, OperationContext
from app.utils.middleware import (
    StructuredLoggingMiddleware, 
    HealthCheckMiddleware, 
    ErrorTrackingMiddleware, 
    EnhancedSecurityHeadersMiddleware, 
    CSRFProtectionMiddleware, 
    AdaptiveRateLimitingMiddleware,
    InputValidationMiddleware,
    RequestSigningMiddleware,
    RateLimitConfig
)
from app.utils.metrics import get_service_metrics, get_health_metrics, reset_all_metrics, MetricsReporter

# Import security monitoring system
from app.services.security_monitoring_init import (
    initialize_security_monitoring, 
    get_security_monitoring_health,
    shutdown_security_monitoring
)

# Configure comprehensive logging system
configure_logging()
logger = get_service_logger("main")

# Initialize services
email_service = EmailService()
auth_code_service = AuthCodeService()
crypto_service = CryptoService()
password_service = PasswordSecurityService(crypto_service)
device_service = DeviceFingerprintingService()
ip_service = IPGeolocationService()

# Initialize Supabase client with service role key for admin operations
supabase: Client = create_client(
    settings.supabase_url,
    settings.supabase_service_role_key
)

# Initialize session manager
session_manager = SessionManager(
    supabase_client=supabase,
    crypto_service=crypto_service,
    device_service=device_service,
    ip_service=ip_service
)

# Initialize authentication service
auth_service = AuthService(
    supabase_client=supabase,
    crypto_service=crypto_service,
    password_service=password_service,
    device_service=device_service,
    ip_service=ip_service,
    session_manager=session_manager,
    email_service=email_service
)

# Initialize additional services for profile management
db_security_service = DatabaseSecurityService(crypto_service=crypto_service, supabase_client=supabase)
audit_logger = AuditLogger()

# Initialize profile service
profile_service = ProfileService(
    supabase_client=supabase,
    crypto_service=crypto_service,
    db_security_service=db_security_service,
    auth_service=auth_service,
    audit_logger=audit_logger
)

app = FastAPI(
    title="Goalkeeper Authentication Service",
    description="State-of-the-art authentication service with advanced security features",
    version="1.0.0",
    docs_url="/docs" if not settings.is_production else None,
    redoc_url="/redoc" if not settings.is_production else None,
)

# Add comprehensive security and monitoring middleware
app.add_middleware(ErrorTrackingMiddleware)
app.add_middleware(StructuredLoggingMiddleware)
app.add_middleware(HealthCheckMiddleware)
app.add_middleware(EnhancedSecurityHeadersMiddleware, enable_csp_reporting=True)
app.add_middleware(InputValidationMiddleware, max_request_size=1024*1024)  # 1MB
app.add_middleware(RequestSigningMiddleware, require_signatures=False)  # Optional for now
# Temporarily disable CSRF protection for development
# app.add_middleware(CSRFProtectionMiddleware, secret_key=settings.supabase_service_role_key)
app.add_middleware(AdaptiveRateLimitingMiddleware, config=RateLimitConfig(
    requests_per_minute=100,
    burst_limit=20,
    enable_captcha=True,
    captcha_threshold=15
))

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",  # Flutter web dev server
        "http://127.0.0.1:3000",  # Alternative localhost
        "http://localhost:8080",  # Alternative Flutter port
        "http://127.0.0.1:8080",  # Alternative localhost
        "*" if not settings.is_production else ""  # Allow all in development
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=[
        "*",
        "Authorization",
        "Content-Type",
        "X-Requested-With",
        "Accept",
        "Origin",
        "User-Agent",
        "DNT",
        "Cache-Control",
        "X-Mx-ReqToken",
        "Keep-Alive",
        "If-Modified-Since",
    ],
    expose_headers=["*"],
)

# Include comprehensive API router
comprehensive_api_router = configure_api_router()
app.include_router(comprehensive_api_router, prefix="/api")

# Register comprehensive error handlers
from app.api.router import http_exception_handler, value_error_handler, general_exception_handler
app.add_exception_handler(HTTPException, http_exception_handler)
app.add_exception_handler(ValueError, value_error_handler)
app.add_exception_handler(Exception, general_exception_handler)


@app.exception_handler(EmailServiceError)
async def email_service_exception_handler(request, exc: EmailServiceError):
    """Handle EmailService exceptions."""
    logger.error(f"EmailService error: {exc}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": True,
            "error_type": "email_service_error",
            "message": str(exc),
            "timestamp": datetime.utcnow().isoformat()
        }
    )


@app.exception_handler(AuthCodeServiceError)
async def auth_code_service_exception_handler(request, exc: AuthCodeServiceError):
    """Handle AuthCodeService exceptions."""
    logger.error(f"AuthCodeService error: {exc}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": True,
            "error_type": "auth_code_service_error",
            "message": str(exc),
            "timestamp": datetime.utcnow().isoformat()
        }
    )


@app.exception_handler(AuthServiceError)
async def auth_service_exception_handler(request, exc: AuthServiceError):
    """Handle AuthService exceptions."""
    logger.error(f"AuthService error: {exc}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": True,
            "error_type": "auth_service_error",
            "message": str(exc),
            "timestamp": datetime.utcnow().isoformat()
        }
    )


@app.exception_handler(CryptoServiceError)
async def crypto_service_exception_handler(request, exc: CryptoServiceError):
    """Handle CryptoService exceptions."""
    logger.error(f"CryptoService error: {exc}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": True,
            "error_type": "crypto_service_error",
            "message": str(exc),
            "timestamp": datetime.utcnow().isoformat()
        }
    )


@app.exception_handler(PasswordSecurityError)
async def password_security_exception_handler(request, exc: PasswordSecurityError):
    """Handle PasswordSecurityService exceptions."""
    logger.error(f"PasswordSecurityService error: {exc}")
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={
            "error": True,
            "error_type": "password_security_error",
            "message": str(exc),
            "timestamp": datetime.utcnow().isoformat()
        }
    )


@app.exception_handler(ProfileServiceError)
async def profile_service_exception_handler(request, exc: ProfileServiceError):
    """Handle ProfileService exceptions."""
    logger.error(f"ProfileService error: {exc}")
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={
            "error": True,
            "error_type": "profile_service_error",
            "message": str(exc),
            "timestamp": datetime.utcnow().isoformat()
        }
    )


@app.exception_handler(ValueError)
async def validation_exception_handler(request, exc: ValueError):
    """Handle validation errors."""
    logger.warning(f"Validation error: {exc}")
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={
            "error": True,
            "error_type": "validation_error",
            "message": str(exc),
            "timestamp": datetime.utcnow().isoformat()
        }
    )


@app.get("/")
async def root() -> Dict[str, Any]:
    """Root endpoint providing API information."""
    return {
        "message": "Goalkeeper Email Service",
        "version": "0.1.0",
        "status": "running",
        "environment": settings.environment,
        "endpoints": {
            "health": "/health",
            "metrics": "/metrics",
            "metrics_text": "/metrics/text",
            "register": "/api/v1/register",
            "login": "/api/v1/login",
            "send_confirmation": "/api/v1/send-confirmation",
            "send_password_reset": "/api/v1/send-password-reset",
            "validate_code": "/api/v1/validate-code",
            "reset_password": "/api/v1/reset-password",
            "profile": "/api/v1/profile/{user_id}",
            "update_profile": "/api/v1/profile/{user_id}",
            "change_email": "/api/v1/profile/{user_id}/change-email",
            "confirm_email_change": "/api/v1/profile/confirm-email-change",
            "delete_account": "/api/v1/profile/{user_id}/delete"
        }
    }


@app.get("/health", response_model=HealthResponse)
async def health_check() -> HealthResponse:
    """Health check endpoint for service monitoring."""
    with OperationContext("health_check", logger.logger) as context:
        try:
            # Get health metrics from our metrics system
            health_metrics = get_health_metrics()
            
            # Perform email service health check
            service_health = await email_service.health_check()
            
            # Combine both health indicators
            metrics_status = health_metrics.get("health_status", "unknown")
            service_status = service_health.get("overall", "unknown")
            
            # Determine overall status (most pessimistic wins)
            if metrics_status == "unhealthy" or service_status == "unhealthy":
                status_text = "unhealthy"
            elif metrics_status == "degraded" or service_status == "degraded":
                status_text = "degraded"
            elif metrics_status == "healthy" and service_status == "healthy":
                status_text = "healthy"
            else:
                status_text = "unknown"
            
            context.log_checkpoint("health_determined", 
                                 metrics_status=metrics_status,
                                 service_status=service_status,
                                 overall_status=status_text)
            
            logger.log_email_operation(
                level=20,  # INFO
                operation="health_check_completed",
                health_status=status_text,
                error_rate=health_metrics.get("error_rate_5min", 0),
                uptime_minutes=health_metrics.get("uptime_minutes", 0)
            )
            
            response = HealthResponse(
                status=status_text,
                timestamp=datetime.utcnow(),
                version="0.1.0",
                environment=settings.environment
            )
            
            # Add health details to response if not production
            if not settings.is_production:
                response_dict = response.dict()
                response_dict["details"] = {
                    "metrics_health": health_metrics,
                    "service_health": service_health
                }
                return response_dict
            
            return response
            
        except Exception as e:
            context.update_context(error=str(e))
            logger.log_email_operation(
                level=40,  # ERROR
                operation="health_check_failed",
                error=str(e)
            )
            
            return HealthResponse(
                status="unhealthy",
                timestamp=datetime.utcnow(),
                version="0.1.0",
                environment=settings.environment
            )


@app.post("/api/v1/register", response_model=UserRegistrationResponse)
async def register_user(request: UserRegistrationRequest) -> UserRegistrationResponse:
    """
    Register a new user with comprehensive security validation.
    
    Args:
        request: UserRegistrationRequest containing email, password, and device info
        
    Returns:
        UserRegistrationResponse indicating registration result
        
    Raises:
        HTTPException: If registration fails
    """
    # Get client IP address
    client_ip = "127.0.0.1"  # Default for testing
    # In production, extract from request headers or middleware
    
    logger.info(f"User registration request for {request.email}")
    
    try:
        result = await auth_service.register_user(
            email=request.email,
            password=request.password,
            ip_address=client_ip,
            device_info=request.device_info
        )
        
        return UserRegistrationResponse(
            success=result.success,
            message=result.message,
            user_id=result.user_id,
            requires_verification=result.requires_additional_verification
        )
        
    except AuthServiceError as e:
        logger.error(f"Registration failed for {request.email}: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        logger.error(f"Unexpected registration error for {request.email}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Registration failed due to internal error"
        )


@app.post("/api/v1/login", response_model=UserLoginResponse)
async def login_user(request: UserLoginRequest) -> UserLoginResponse:
    """
    Authenticate user with comprehensive security analysis.
    
    Args:
        request: UserLoginRequest containing email, password, and device info
        
    Returns:
        UserLoginResponse with authentication result and tokens
        
    Raises:
        HTTPException: If authentication fails
    """
    # Get client IP address
    client_ip = "127.0.0.1"  # Default for testing
    # In production, extract from request headers or middleware
    
    logger.info(f"User login request for {request.email}")
    
    try:
        result = await auth_service.authenticate_user(
            email=request.email,
            password=request.password,
            ip_address=client_ip,
            device_info=request.device_info
        )
        
        # Calculate token expiration (15 minutes for access token)
        expires_in = 15 * 60 if result.access_token else None
        
        return UserLoginResponse(
            success=result.success,
            message=result.message,
            user_id=result.user_id,
            access_token=result.access_token,
            refresh_token=result.refresh_token,
            expires_in=expires_in,
            session_id=result.session_id,
            security_score=result.security_score
        )
        
    except AuthServiceError as e:
        logger.error(f"Login failed for {request.email}: {e}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e)
        )
    except Exception as e:
        logger.error(f"Unexpected login error for {request.email}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Authentication failed due to internal error"
        )


@app.post("/api/v1/refresh-token", response_model=TokenRefreshResponse)
async def refresh_authentication_token(request: TokenRefreshRequest) -> TokenRefreshResponse:
    """
    Refresh authentication tokens with security validation.
    
    This endpoint implements token rotation with refresh token families for security.
    It validates the refresh token, performs security checks, and issues new tokens.
    """
    operation_context = OperationContext(
        operation_name="refresh_token",
        logger=logger,
        user_id=None,  # Will be extracted from token
        correlation_id=None
    )
    
    with operation_context:
        try:
            logger.info("Token refresh request received")
            
            # Get client IP and user agent from request
            from fastapi import Request
            import inspect
            
            # Get the actual request object from the call stack
            frame = inspect.currentframe()
            while frame:
                if 'request' in frame.f_locals and hasattr(frame.f_locals['request'], 'client'):
                    actual_request = frame.f_locals['request']
                    break
                frame = frame.f_back
            
            client_ip = "127.0.0.1"  # Default fallback
            user_agent = None
            
            if 'actual_request' in locals():
                client_ip = actual_request.client.host if actual_request.client else "127.0.0.1"
                user_agent = actual_request.headers.get("user-agent")
            
            # Refresh tokens using auth service
            auth_result = await auth_service.refresh_token(
                refresh_token=request.refresh_token,
                ip_address=client_ip,
                user_agent=user_agent,
                device_info=request.device_info
            )
            
            if not auth_result.success:
                logger.warning(f"Token refresh failed: {auth_result.message}")
                return TokenRefreshResponse(
                    success=False,
                    message=auth_result.message,
                    access_token=None,
                    refresh_token=None,
                    expires_in=None,
                    session_id=None,
                    security_score=auth_result.security_score
                )
            
            logger.info("Token refresh successful")
            
            return TokenRefreshResponse(
                success=True,
                message="Tokens refreshed successfully",
                access_token=auth_result.access_token,
                refresh_token=auth_result.refresh_token,
                expires_in=15 * 60,  # 15 minutes in seconds
                session_id=auth_result.session_id,
                security_score=auth_result.security_score
            )
            
        except AuthServiceError as e:
            logger.error(f"Auth service error during token refresh: {e}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(e)
            )
        except SessionManagerError as e:
            logger.error(f"Session manager error during token refresh: {e}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Token refresh failed"
            )
        except Exception as e:
            logger.error(f"Unexpected error during token refresh: {e}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Token refresh failed due to internal error"
            )


@app.post("/api/v1/validate-session", response_model=SessionValidationResponse)
async def validate_user_session(request: SessionValidationRequest) -> SessionValidationResponse:
    """
    Validate a session token with comprehensive security checks.
    
    This endpoint validates JWT access tokens, performs security analysis,
    and returns session validity with security context.
    """
    operation_context = OperationContext(
        operation="validate_session",
        user_id=None,  # Will be extracted from token
        correlation_id=None
    )
    
    with operation_context:
        try:
            logger.debug("Session validation request received")
            
            # Get client IP and user agent from request
            from fastapi import Request
            import inspect
            
            # Get the actual request object from the call stack
            frame = inspect.currentframe()
            while frame:
                if 'request' in frame.f_locals and hasattr(frame.f_locals['request'], 'client'):
                    actual_request = frame.f_locals['request']
                    break
                frame = frame.f_back
            
            client_ip = "127.0.0.1"  # Default fallback
            user_agent = None
            
            if 'actual_request' in locals():
                client_ip = actual_request.client.host if actual_request.client else "127.0.0.1"
                user_agent = actual_request.headers.get("user-agent")
            
            # Validate session using auth service
            auth_result = await auth_service.validate_session(
                access_token=request.access_token,
                ip_address=client_ip,
                user_agent=user_agent
            )
            
            if not auth_result.success:
                logger.debug(f"Session validation failed: {auth_result.message}")
                return SessionValidationResponse(
                    valid=False,
                    message=auth_result.message,
                    user_id=auth_result.user_id,
                    session_id=auth_result.session_id,
                    security_score=auth_result.security_score,
                    requires_refresh=auth_result.requires_additional_verification
                )
            
            logger.debug(f"Session validation successful for user {auth_result.user_id}")
            
            return SessionValidationResponse(
                valid=True,
                message="Session is valid",
                user_id=auth_result.user_id,
                session_id=auth_result.session_id,
                security_score=auth_result.security_score,
                requires_refresh=False
            )
            
        except AuthServiceError as e:
            logger.error(f"Auth service error during session validation: {e}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(e)
            )
        except SessionManagerError as e:
            logger.error(f"Session manager error during session validation: {e}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Session validation failed"
            )
        except Exception as e:
            logger.error(f"Unexpected error during session validation: {e}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Session validation failed due to internal error"
            )


@app.post("/api/v1/logout", response_model=LogoutResponse)
async def logout_user_session(request: LogoutRequest) -> LogoutResponse:
    """
    Logout user and invalidate session(s).
    
    This endpoint supports both single session logout and logout from all devices.
    It securely invalidates sessions and cleans up associated data.
    """
    operation_context = OperationContext(
        operation="logout",
        user_id=None,  # Will be extracted from session
        correlation_id=None
    )
    
    with operation_context:
        try:
            logger.info(f"Logout request received - all_devices: {request.all_devices}")
            
            # For logout, we need either session_id or to extract user_id from a token
            # Since we don't have a token in the request, we'll need the session_id
            if not request.session_id and not request.all_devices:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="session_id is required for single session logout"
                )
            
            # If all_devices logout, we need to get user_id from the session_id first
            user_id = None
            if request.all_devices and request.session_id:
                # Get user_id from session
                try:
                    user_sessions = await session_manager.get_user_sessions("dummy")  # This won't work, need better approach
                except:
                    pass
            
            # Logout using auth service
            success = await auth_service.logout_user(
                session_id=request.session_id or "",
                user_id=user_id,
                all_devices=request.all_devices
            )
            
            if not success:
                logger.warning("Logout failed")
                return LogoutResponse(
                    success=False,
                    message="Logout failed",
                    sessions_invalidated=0
                )
            
            sessions_invalidated = 1 if not request.all_devices else None
            logger.info(f"Logout successful - sessions invalidated: {sessions_invalidated}")
            
            return LogoutResponse(
                success=True,
                message="Logout successful",
                sessions_invalidated=sessions_invalidated
            )
            
        except AuthServiceError as e:
            logger.error(f"Auth service error during logout: {e}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(e)
            )
        except SessionManagerError as e:
            logger.error(f"Session manager error during logout: {e}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Logout failed"
            )
        except Exception as e:
            logger.error(f"Unexpected error during logout: {e}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Logout failed due to internal error"
            )


@app.post("/api/v1/csp-report")
async def csp_violation_report(request: Request):
    """
    Handle Content Security Policy violation reports.
    
    This endpoint receives CSP violation reports and logs them for security monitoring.
    """
    try:
        # Get the raw body for CSP reports
        body = await request.body()
        
        # Parse CSP report
        try:
            csp_report = json.loads(body)
            
            # Extract violation details
            violation_details = csp_report.get("csp-report", {})
            
            logger.warning(
                "CSP violation reported",
                extra={
                    "violation_type": "csp_violation",
                    "blocked_uri": violation_details.get("blocked-uri"),
                    "document_uri": violation_details.get("document-uri"),
                    "violated_directive": violation_details.get("violated-directive"),
                    "original_policy": violation_details.get("original-policy"),
                    "referrer": violation_details.get("referrer"),
                    "script_sample": violation_details.get("script-sample"),
                    "client_ip": request.client.host if request.client else "unknown",
                    "user_agent": request.headers.get("user-agent")
                }
            )
            
            # Record CSP violation metrics
            performance_metrics.record_counter(
                "csp_violations_total",
                tags={
                    "violated_directive": violation_details.get("violated-directive", "unknown"),
                    "blocked_uri_scheme": violation_details.get("blocked-uri", "").split(":")[0] if violation_details.get("blocked-uri") else "unknown"
                }
            )
            
        except json.JSONDecodeError:
            logger.warning("Invalid CSP report received", extra={"raw_body": body.decode('utf-8', errors='ignore')})
        
        # Always return 204 No Content for CSP reports
        return Response(status_code=204)
        
    except Exception as e:
        logger.error(f"CSP report handling error: {e}")
        return Response(status_code=204)  # Still return 204 to not break CSP reporting


@app.get("/api/v1/sessions/{user_id}", response_model=UserSessionsResponse)
async def get_user_sessions_endpoint(user_id: str) -> UserSessionsResponse:
    """
    Get all active sessions for a user.
    
    This endpoint returns information about all active sessions for the specified user,
    including security context and device information.
    """
    operation_context = OperationContext(
        operation="get_user_sessions",
        user_id=user_id,
        correlation_id=None
    )
    
    with operation_context:
        try:
            logger.debug(f"Get sessions request for user {user_id}")
            
            # Get user sessions using auth service
            sessions = await auth_service.get_user_sessions(user_id)
            
            logger.debug(f"Found {len(sessions)} sessions for user {user_id}")
            
            return UserSessionsResponse(
                success=True,
                message=f"Found {len(sessions)} active sessions",
                sessions=sessions,
                total_sessions=len(sessions)
            )
            
        except AuthServiceError as e:
            logger.error(f"Auth service error getting sessions for user {user_id}: {e}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(e)
            )
        except SessionManagerError as e:
            logger.error(f"Session manager error getting sessions for user {user_id}: {e}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Failed to retrieve sessions"
            )
        except Exception as e:
            logger.error(f"Unexpected error getting sessions for user {user_id}: {e}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to retrieve sessions due to internal error"
            )


@app.post("/api/v1/send-confirmation", response_model=EmailResponse)
async def send_confirmation_email(request: EmailRequest) -> EmailResponse:
    """
    Send a confirmation email to the specified user.
    
    Args:
        request: EmailRequest containing email and user_id
        
    Returns:
        EmailResponse indicating success or failure
        
    Raises:
        HTTPException: If email sending fails
    """
    logger.info(
        f"Confirmation email request received for user {request.user_id} at {request.email}"
    )
    
    try:
        response = await email_service.send_confirmation_email(
            email=request.email,
            user_id=request.user_id
        )
        
        if response.success:
            logger.info(
                f"Confirmation email sent successfully to {request.email} "
                f"with message ID: {response.message_id}"
            )
        else:
            logger.warning(
                f"Confirmation email failed for {request.email}: {response.message}"
            )
        
        return response
        
    except EmailServiceError as e:
        logger.error(f"EmailService error sending confirmation email: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to send confirmation email: {e}"
        )
    except Exception as e:
        logger.error(f"Unexpected error sending confirmation email: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )


@app.post("/api/v1/send-password-reset", response_model=PasswordResetRequestResponse)
async def request_password_reset(request: PasswordResetRequestRequest) -> PasswordResetRequestResponse:
    """
    Request a password reset with ultra-secure validation and rate limiting.
    
    This endpoint implements:
    - Advanced rate limiting (3 per hour per IP)
    - Cryptographically secure 8-digit code generation with Argon2id hashing
    - IP geolocation and device fingerprinting for threat detection
    - Temporary IP blocking for abuse prevention
    
    Args:
        request: PasswordResetRequestRequest containing email and device info
        
    Returns:
        PasswordResetRequestResponse indicating success or failure
        
    Raises:
        HTTPException: If password reset request fails
    """
    # Get client IP address and user agent
    from fastapi import Request
    import inspect
    
    # Get the actual request object from the call stack
    frame = inspect.currentframe()
    while frame:
        if 'request' in frame.f_locals and hasattr(frame.f_locals['request'], 'client'):
            actual_request = frame.f_locals['request']
            break
        frame = frame.f_back
    
    client_ip = "127.0.0.1"  # Default fallback
    user_agent = None
    
    if 'actual_request' in locals():
        client_ip = actual_request.client.host if actual_request.client else "127.0.0.1"
        user_agent = actual_request.headers.get("user-agent")
    
    logger.info(f"Ultra-secure password reset request for {request.email} from {client_ip}")
    
    try:
        # Initialize password reset service
        from app.services.password_reset_service import PasswordResetService
        password_reset_service = PasswordResetService(
            supabase_client=supabase,
            crypto_service=crypto_service,
            auth_code_service=auth_code_service,
            ip_service=ip_service,
            device_service=device_service,
            session_manager=session_manager,
            email_service=email_service
        )
        
        # Process password reset request
        result = await password_reset_service.request_password_reset(
            email=request.email,
            ip_address=client_ip,
            user_agent=user_agent,
            device_info=request.device_info
        )
        
        if result.success:
            logger.info(f"Password reset request processed successfully for {request.email}")
        else:
            logger.warning(f"Password reset request failed for {request.email}: {result.message}")
        
        return PasswordResetRequestResponse(
            success=result.success,
            message=result.message,
            threat_score=result.threat_score,
            blocked_until=result.blocked_until
        )
        
    except Exception as e:
        logger.error(f"Password reset request failed for {request.email}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Password reset request failed due to internal error"
        )


@app.post("/api/v1/validate-code", response_model=CodeValidationResponse)
async def validate_authentication_code(request: CodeValidationRequest) -> CodeValidationResponse:
    """
    Validate an authentication code.
    
    Args:
        request: CodeValidationRequest containing code and code_type
        
    Returns:
        CodeValidationResponse indicating validation result
        
    Raises:
        HTTPException: If validation process fails
    """
    logger.info(
        f"Code validation request received for code type: {request.code_type}"
    )
    
    try:
        # Validate the authentication code
        auth_code = auth_code_service.validate_code(
            code=request.code,
            code_type=request.code_type
        )
        
        if auth_code:
            # Code is valid, mark it as used
            success = auth_code_service.invalidate_code(
                code=request.code,
                code_type=request.code_type
            )
            
            if success:
                logger.info(
                    f"Authentication code validated and invalidated for user {auth_code.user_id}"
                )
                return CodeValidationResponse(
                    valid=True,
                    user_id=auth_code.user_id,
                    message="Authentication code is valid"
                )
            else:
                logger.error(
                    f"Failed to invalidate authentication code for user {auth_code.user_id}"
                )
                return CodeValidationResponse(
                    valid=False,
                    message="Code validation failed during invalidation"
                )
        else:
            logger.info("Authentication code validation failed - code not found or invalid")
            return CodeValidationResponse(
                valid=False,
                message="Authentication code is invalid, expired, or already used"
            )
            
    except AuthCodeServiceError as e:
        logger.error(f"AuthCodeService error validating code: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to validate authentication code: {e}"
        )
    except Exception as e:
        logger.error(f"Unexpected error validating authentication code: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )


@app.post("/api/v1/validate-password-reset", response_model=CodeValidationResponse)
async def validate_password_reset_code(request: CodeValidationRequest) -> CodeValidationResponse:
    """
    Validate a password reset code without consuming it.
    
    This endpoint validates if a password reset code is valid and not expired,
    but does not mark it as used. This allows the frontend to show the password
    reset form only for valid codes.
    
    Args:
        request: CodeValidationRequest containing the reset code
        
    Returns:
        CodeValidationResponse indicating if the code is valid
        
    Raises:
        HTTPException: If validation process fails
    """
    logger.info(f"Password reset code validation request for code: {request.code[:4]}****")
    
    try:
        # Initialize password reset service
        from app.services.password_reset_service import PasswordResetService
        password_reset_service = PasswordResetService(
            supabase_client=supabase,
            crypto_service=crypto_service,
            auth_code_service=auth_code_service,
            ip_service=ip_service,
            device_service=device_service,
            session_manager=session_manager,
            email_service=email_service
        )
        
        # Validate the reset code (without consuming it)
        is_valid = await password_reset_service.validate_reset_code(request.code)
        
        if is_valid:
            logger.info(f"Password reset code validated successfully: {request.code[:4]}****")
            return CodeValidationResponse(
                valid=True,
                message="Reset code is valid",
                user_id=None  # Don't expose user ID for security
            )
        else:
            logger.warning(f"Invalid password reset code: {request.code[:4]}****")
            return CodeValidationResponse(
                valid=False,
                message="Invalid or expired reset code",
                user_id=None
            )
        
    except Exception as e:
        logger.error(f"Password reset code validation failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Code validation failed due to internal error"
        )


@app.post("/api/v1/reset-password", response_model=PasswordResetConfirmResponse)
async def confirm_password_reset(request: PasswordResetConfirmRequest) -> PasswordResetConfirmResponse:
    """
    Confirm password reset with ultra-secure validation and progressive delays.
    
    This endpoint implements:
    - Progressive delay mechanism (1s, 5s, 15s) for failed reset attempts
    - Cryptographically secure code validation with Argon2id
    - Session invalidation and security notifications
    - Temporary IP blocking and reputation scoring for abuse prevention
    
    Args:
        request: PasswordResetConfirmRequest containing code, new_password, and device info
        
    Returns:
        PasswordResetConfirmResponse indicating success or failure
        
    Raises:
        HTTPException: If password reset confirmation fails
    """
    # Get client IP address and user agent
    from fastapi import Request
    import inspect
    
    # Get the actual request object from the call stack
    frame = inspect.currentframe()
    while frame:
        if 'request' in frame.f_locals and hasattr(frame.f_locals['request'], 'client'):
            actual_request = frame.f_locals['request']
            break
        frame = frame.f_back
    
    client_ip = "127.0.0.1"  # Default fallback
    user_agent = None
    
    if 'actual_request' in locals():
        client_ip = actual_request.client.host if actual_request.client else "127.0.0.1"
        user_agent = actual_request.headers.get("user-agent")
    
    logger.info(f"Ultra-secure password reset confirmation for code: {request.code[:4]}**** from {client_ip}")
    
    try:
        # Initialize password reset service
        from app.services.password_reset_service import PasswordResetService
        password_reset_service = PasswordResetService(
            supabase_client=supabase,
            crypto_service=crypto_service,
            auth_code_service=auth_code_service,
            ip_service=ip_service,
            device_service=device_service,
            session_manager=session_manager,
            email_service=email_service
        )
        
        # Process password reset confirmation
        result = await password_reset_service.confirm_password_reset(
            code=request.code,
            new_password=request.new_password,
            ip_address=client_ip,
            user_agent=user_agent,
            device_info=request.device_info
        )
        
        if result.success:
            logger.info(f"Password reset completed successfully for user {result.user_id}")
        else:
            logger.warning(f"Password reset confirmation failed: {result.message}")
        
        return PasswordResetConfirmResponse(
            success=result.success,
            message=result.message,
            user_id=result.user_id,
            sessions_invalidated=result.success,  # Sessions are invalidated on successful reset
            threat_score=result.threat_score,
            delay_applied=result.delay_seconds if result.requires_delay else None
        )
        
    except Exception as e:
        logger.error(f"Password reset confirmation failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Password reset confirmation failed due to internal error"
        )


@app.get("/api/v1/profile/{user_id}", response_model=ProfileResponse)
async def get_user_profile(user_id: str, request: Request) -> ProfileResponse:
    """
    Retrieve user profile with field-level decryption.
    
    This endpoint implements:
    - Session validation with security context
    - Field-level decryption for sensitive data
    - Comprehensive audit logging
    - Zero-trust verification
    
    Args:
        user_id: User identifier
        request: FastAPI request object for extracting headers
        
    Returns:
        ProfileResponse with profile data
        
    Raises:
        HTTPException: If profile retrieval fails
    """
    try:
        # Extract access token from Authorization header
        auth_header = request.headers.get("authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid authorization header"
            )
        
        access_token = auth_header.split(" ")[1]
        client_ip = request.client.host if request.client else "127.0.0.1"
        
        logger.info(f"Profile retrieval request for user {user_id}")
        
        # Get profile using profile service
        result = await profile_service.get_profile(
            user_id=user_id,
            access_token=access_token,
            requesting_ip=client_ip
        )
        
        return ProfileResponse(
            success=result["success"],
            profile=result["profile"],
            security_score=result["security_score"],
            last_updated=result.get("last_updated")
        )
        
    except ProfileServiceError as e:
        logger.error(f"Profile retrieval failed for user {user_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        logger.error(f"Unexpected error retrieving profile for user {user_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Profile retrieval failed due to internal error"
        )


@app.put("/api/v1/profile/{user_id}", response_model=ProfileUpdateResponse)
async def update_user_profile(user_id: str, update_request: ProfileUpdateRequest, request: Request) -> ProfileUpdateResponse:
    """
    Update user profile with re-authentication for sensitive fields.
    
    This endpoint implements:
    - Re-authentication for sensitive field updates
    - Change approval workflows for critical modifications
    - Field-level encryption for sensitive data
    - Comprehensive audit logging
    
    Args:
        user_id: User identifier
        update_request: ProfileUpdateRequest with updates and optional password
        request: FastAPI request object for extracting headers
        
    Returns:
        ProfileUpdateResponse with update result
        
    Raises:
        HTTPException: If profile update fails
    """
    try:
        # Extract access token from Authorization header
        auth_header = request.headers.get("authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid authorization header"
            )
        
        access_token = auth_header.split(" ")[1]
        client_ip = request.client.host if request.client else "127.0.0.1"
        
        logger.info(f"Profile update request for user {user_id}")
        
        # Update profile using profile service
        result = await profile_service.update_profile(
            user_id=user_id,
            access_token=access_token,
            updates=update_request.updates,
            requesting_ip=client_ip,
            current_password=update_request.current_password
        )
        
        return ProfileUpdateResponse(
            success=result.success,
            message=result.message,
            requires_reauth=result.requires_reauth,
            approval_required=result.approval_required,
            approval_id=result.approval_id,
            updated_fields=result.updated_fields,
            security_score=result.security_score
        )
        
    except ProfileServiceError as e:
        logger.error(f"Profile update failed for user {user_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        logger.error(f"Unexpected error updating profile for user {user_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Profile update failed due to internal error"
        )


@app.post("/api/v1/profile/{user_id}/change-email", response_model=EmailChangeResponse)
async def request_email_change(user_id: str, email_change_request: EmailChangeRequest, request: Request) -> EmailChangeResponse:
    """
    Request email change with dual verification.
    
    This endpoint implements:
    - Password verification for security
    - Dual email verification (old and new)
    - Comprehensive audit logging
    - Email uniqueness validation
    
    Args:
        user_id: User identifier
        email_change_request: EmailChangeRequest with new email and password
        request: FastAPI request object for extracting headers
        
    Returns:
        EmailChangeResponse with request result
        
    Raises:
        HTTPException: If email change request fails
    """
    try:
        # Extract access token from Authorization header
        auth_header = request.headers.get("authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid authorization header"
            )
        
        access_token = auth_header.split(" ")[1]
        client_ip = request.client.host if request.client else "127.0.0.1"
        
        logger.info(f"Email change request for user {user_id} to {email_change_request.new_email}")
        
        # Request email change using profile service
        result = await profile_service.request_email_change(
            user_id=user_id,
            access_token=access_token,
            new_email=email_change_request.new_email,
            current_password=email_change_request.current_password,
            requesting_ip=client_ip
        )
        
        return EmailChangeResponse(
            success=result["success"],
            message=result["message"],
            expires_in_hours=result.get("expires_in_hours")
        )
        
    except ProfileServiceError as e:
        logger.error(f"Email change request failed for user {user_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        logger.error(f"Unexpected error requesting email change for user {user_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Email change request failed due to internal error"
        )


@app.post("/api/v1/profile/confirm-email-change", response_model=EmailChangeConfirmResponse)
async def confirm_email_change(confirm_request: EmailChangeConfirmRequest, request: Request) -> EmailChangeConfirmResponse:
    """
    Confirm email change with dual verification.
    
    This endpoint implements:
    - Dual token verification (old and new email)
    - Session invalidation for security
    - Comprehensive audit logging
    - Automatic cleanup of expired requests
    
    Args:
        confirm_request: EmailChangeConfirmRequest with both tokens
        request: FastAPI request object for extracting IP
        
    Returns:
        EmailChangeConfirmResponse with confirmation result
        
    Raises:
        HTTPException: If email change confirmation fails
    """
    try:
        client_ip = request.client.host if request.client else "127.0.0.1"
        
        logger.info("Email change confirmation attempt")
        
        # Confirm email change using profile service
        result = await profile_service.confirm_email_change(
            old_email_token=confirm_request.old_email_token,
            new_email_token=confirm_request.new_email_token,
            requesting_ip=client_ip
        )
        
        return EmailChangeConfirmResponse(
            success=result["success"],
            message=result["message"],
            new_email=result.get("new_email"),
            sessions_invalidated=result.get("sessions_invalidated", False)
        )
        
    except ProfileServiceError as e:
        logger.error(f"Email change confirmation failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        logger.error(f"Unexpected error confirming email change: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Email change confirmation failed due to internal error"
        )


@app.put("/api/v1/update-password")
async def update_user_password(request: Request) -> Dict[str, Any]:
    """
    Update user password with current session validation.
    
    This endpoint updates the password for the currently authenticated user.
    """
    try:
        # Get request body
        body = await request.json()
        new_password = body.get('new_password')
        
        if not new_password:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="new_password is required"
            )
        
        # Extract access token from Authorization header
        auth_header = request.headers.get("authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid authorization header"
            )
        
        access_token = auth_header.split(" ")[1]
        client_ip = request.client.host if request.client else "127.0.0.1"
        
        # Validate session and get user info
        auth_result = await auth_service.validate_session(
            access_token=access_token,
            ip_address=client_ip,
            user_agent=request.headers.get("user-agent")
        )
        
        if not auth_result.success:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired session"
            )
        
        user_id = auth_result.user_id
        logger.info(f"Password update request for user {user_id}")
        
        # Update password using profile service
        result = await profile_service.update_profile(
            user_id=user_id,
            access_token=access_token,
            updates={'password': new_password},
            requesting_ip=client_ip,
            current_password=None  # Not required for password updates via session
        )
        
        return {
            "success": result.success,
            "message": result.message or "Password updated successfully"
        }
        
    except ProfileServiceError as e:
        logger.error(f"Password update failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        logger.error(f"Unexpected error updating password: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Password update failed due to internal error"
        )


@app.delete("/api/v1/profile/{user_id}/delete", response_model=AccountDeletionResponse)
async def delete_user_account(user_id: str, deletion_request: AccountDeletionRequest, request: Request) -> AccountDeletionResponse:
    """
    Securely delete user account with cryptographic erasure.
    
    This endpoint implements:
    - Password verification for security
    - Confirmation phrase requirement
    - Cryptographic data erasure
    - Compliance logging and audit trail
    - Secure cleanup of all user data
    
    Args:
        user_id: User identifier
        deletion_request: AccountDeletionRequest with password and confirmation
        request: FastAPI request object for extracting headers
        
    Returns:
        AccountDeletionResponse with deletion result
        
    Raises:
        HTTPException: If account deletion fails
    """
    try:
        # Extract access token from Authorization header
        auth_header = request.headers.get("authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid authorization header"
            )
        
        access_token = auth_header.split(" ")[1]
        client_ip = request.client.host if request.client else "127.0.0.1"
        
        logger.info(f"Account deletion request for user {user_id}")
        
        # Delete account using profile service
        result = await profile_service.delete_account(
            user_id=user_id,
            access_token=access_token,
            current_password=deletion_request.current_password,
            requesting_ip=client_ip,
            confirmation_phrase=deletion_request.confirmation_phrase
        )
        
        return AccountDeletionResponse(
            success=result["success"],
            message=result["message"],
            deletion_timestamp=result.get("deletion_timestamp"),
            compliance_reference=result.get("compliance_reference")
        )
        
    except ProfileServiceError as e:
        logger.error(f"Account deletion failed for user {user_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        logger.error(f"Unexpected error deleting account for user {user_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Account deletion failed due to internal error"
        )


@app.get("/metrics")
async def get_metrics() -> Dict[str, Any]:
    """
    Get comprehensive service metrics in JSON format.
    
    Returns:
        Dict containing detailed service metrics and performance data
    """
    with OperationContext("get_metrics", logger.logger) as context:
        try:
            metrics_data = get_service_metrics()
            health_data = get_health_metrics()
            
            context.log_checkpoint("metrics_collected", 
                                 metrics_count=len(metrics_data),
                                 health_status=health_data.get("health_status"))
            
            return {
                "service_metrics": metrics_data,
                "health_metrics": health_data,
                "generated_at": datetime.utcnow().isoformat()
            }
        except Exception as e:
            context.update_context(error=str(e))
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to retrieve metrics"
            )


@app.get("/metrics/text", response_class=PlainTextResponse)
async def get_metrics_text() -> str:
    """
    Get service metrics in human-readable text format.
    
    Returns:
        Plain text formatted metrics report
    """
    with OperationContext("get_metrics_text", logger.logger):
        try:
            return MetricsReporter.generate_text_report()
        except Exception as e:
            logger.error(f"Failed to generate text metrics report: {e}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to generate metrics report"
            )


@app.post("/metrics/reset")
async def reset_metrics() -> Dict[str, str]:
    """
    Reset all collected metrics data.
    
    Note: This endpoint is only available in development mode.
    
    Returns:
        Confirmation message
    """
    if settings.is_production:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Metrics reset is not allowed in production"
        )
    
    with OperationContext("reset_metrics", logger.logger):
        try:
            reset_all_metrics()
            logger.info("All metrics have been reset")
            return {"message": "All metrics have been reset successfully"}
        except Exception as e:
            logger.error(f"Failed to reset metrics: {e}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to reset metrics"
            )


@app.on_event("startup")
async def startup_event():
    """Application startup event handler."""
    logger.info("Starting Goalkeeper Email Service")
    logger.info(f"Environment: {settings.environment}")
    logger.info(f"Host: {settings.host}:{settings.port}")
    logger.info(f"Log level: {settings.log_level}")
    
    # Log service configuration (without sensitive data)
    service_info = email_service.get_service_info()
    logger.info(f"Email service configured: {service_info}")
    
    # Initialize security monitoring and alerting system
    try:
        logger.info("Initializing security monitoring and alerting system...")
        monitoring_result = await initialize_security_monitoring()
        
        if monitoring_result["success"]:
            logger.info(
                f"Security monitoring system initialized successfully: "
                f"{len(monitoring_result['components_initialized'])}/{monitoring_result['total_components']} components"
            )
        else:
            logger.warning(
                f"Security monitoring system partially initialized: "
                f"{len(monitoring_result['components_initialized'])}/{monitoring_result['total_components']} components, "
                f"errors: {monitoring_result['errors']}"
            )
    except Exception as e:
        logger.error(f"Failed to initialize security monitoring system: {e}", exc_info=True)


@app.on_event("shutdown")
async def shutdown_event():
    """Application shutdown event handler."""
    logger.info("Shutting down Goalkeeper Email Service")
    
    # Shutdown security monitoring system
    try:
        logger.info("Shutting down security monitoring and alerting system...")
        await shutdown_security_monitoring()
        logger.info("Security monitoring system shutdown completed")
    except Exception as e:
        logger.error(f"Error shutting down security monitoring system: {e}", exc_info=True)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        app, 
        host=settings.host, 
        port=settings.port,
        log_level=settings.log_level.lower()
    )