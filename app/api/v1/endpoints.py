"""
Comprehensive API endpoints with security-first error handling and versioning.

This module provides:
- All authentication API endpoints with consistent error handling
- Security-first error responses that prevent information disclosure
- Health check endpoints with security monitoring integration
- API versioning and backward compatibility
- Comprehensive request/response validation
"""

from datetime import datetime
from typing import Dict, Any, Optional, List

from fastapi import APIRouter, Request, HTTPException, status, Depends
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from app.models.requests import (
    UserRegistrationRequest, UserLoginRequest, TokenRefreshRequest,
    SessionValidationRequest, LogoutRequest, PasswordResetRequestRequest,
    PasswordResetConfirmRequest, ProfileUpdateRequest, EmailChangeRequest,
    EmailChangeConfirmRequest, AccountDeletionRequest
)
from app.models.responses import (
    UserRegistrationResponse, UserLoginResponse, TokenRefreshResponse,
    SessionValidationResponse, LogoutResponse, PasswordResetRequestResponse,
    PasswordResetConfirmResponse, ProfileResponse, ProfileUpdateResponse,
    EmailChangeResponse, EmailChangeConfirmResponse, AccountDeletionResponse
)
from app.utils.error_handling import create_error_response, error_handler
from app.utils.api_versioning import (
    version_manager, get_api_version, add_version_info_to_response,
    VersionCompatibilityResponse
)
from app.utils.health_monitoring import health_monitor, ComprehensiveHealthResponse
from app.utils.logging import get_service_logger, OperationContext
from app.services.auth_service import AuthService, AuthServiceError
from app.services.profile_service import ProfileService, ProfileServiceError
from app.config import settings

# Import security monitoring endpoints
from app.api.v1.security_monitoring_endpoints import router as security_router
# Import audit endpoints
from app.api.audit_endpoints import router as audit_router

# Initialize logger
logger = get_service_logger("api_endpoints")

# Initialize security
security = HTTPBearer(auto_error=False)

# Create API router
router = APIRouter(prefix="/api/v1", tags=["Authentication API v1"])

# Include audit endpoints
router.include_router(audit_router, tags=["Audit & Logging"])

# Include security monitoring endpoints
router.include_router(security_router)


def get_client_info(request: Request) -> Dict[str, Any]:
    """Extract client information from request."""
    return {
        "ip_address": request.client.host if request.client else "unknown",
        "user_agent": request.headers.get("user-agent", ""),
        "device_info": {
            "user_agent": request.headers.get("user-agent", ""),
            "accept": request.headers.get("accept", ""),
            "accept_language": request.headers.get("accept-language", ""),
            "accept_encoding": request.headers.get("accept-encoding", "")
        }
    }


async def get_auth_service() -> AuthService:
    """Dependency to get auth service instance."""
    # In a real implementation, this would be injected properly
    # For now, we'll import the global instance
    from app.main import auth_service
    return auth_service


async def get_profile_service() -> ProfileService:
    """Dependency to get profile service instance."""
    # In a real implementation, this would be injected properly
    from app.main import profile_service
    return profile_service


# Health and Status Endpoints

@router.get("/health", response_model=ComprehensiveHealthResponse)
async def comprehensive_health_check(
    request: Request,
    include_details: bool = False
) -> ComprehensiveHealthResponse:
    """
    Comprehensive health check endpoint with security monitoring integration.
    
    This endpoint provides detailed health information about all system components,
    including security metrics, system performance, and dependency status.
    """
    
    with OperationContext("health_check", logger.logger) as context:
        try:
            # Get API version for response
            api_version = get_api_version(request)
            
            # Perform comprehensive health check
            health_response = await health_monitor.perform_comprehensive_health_check(
                include_details=include_details or not settings.is_production
            )
            
            # Add version information
            health_dict = health_response.dict()
            health_dict = add_version_info_to_response(health_dict, request)
            
            context.log_checkpoint("health_check_completed", 
                                 status=health_response.overall_status,
                                 components_checked=len(health_response.components))
            
            return ComprehensiveHealthResponse(**health_dict)
            
        except Exception as e:
            context.update_context(error=str(e))
            logger.error(f"Health check failed: {e}", exc_info=True)
            
            return create_error_response(
                error_code="SVC_001",
                request=request,
                exception=e,
                user_message="Health check temporarily unavailable"
            )


@router.get("/health/simple")
async def simple_health_check(request: Request) -> Dict[str, Any]:
    """
    Simple health check endpoint for load balancers and basic monitoring.
    
    Returns minimal health information with fast response time.
    """
    
    try:
        # Get API version
        api_version = get_api_version(request)
        
        # Simple health check
        response_data = {
            "status": "healthy",
            "timestamp": datetime.utcnow().isoformat(),
            "version": "1.0",
            "environment": settings.environment
        }
        
        # Add version information
        response_data = add_version_info_to_response(response_data, request)
        
        return response_data
        
    except Exception as e:
        logger.error(f"Simple health check failed: {e}")
        
        return create_error_response(
            error_code="SVC_001",
            request=request,
            exception=e,
            user_message="Service temporarily unavailable"
        )


@router.get("/version", response_model=VersionCompatibilityResponse)
async def get_version_info(request: Request) -> VersionCompatibilityResponse:
    """
    Get API version information and compatibility status.
    
    This endpoint provides information about the current API version,
    deprecation status, and migration guidance.
    """
    
    try:
        # Get requested version
        requested_version = get_api_version(request)
        
        # Get compatibility information
        compatibility = version_manager.check_version_compatibility(requested_version)
        
        return VersionCompatibilityResponse(**compatibility)
        
    except Exception as e:
        logger.error(f"Version info request failed: {e}")
        
        return create_error_response(
            error_code="GEN_001",
            request=request,
            exception=e,
            user_message="Unable to retrieve version information"
        )


# Authentication Endpoints

@router.post("/register", response_model=UserRegistrationResponse)
async def register_user(
    request: UserRegistrationRequest,
    http_request: Request,
    auth_service: AuthService = Depends(get_auth_service)
) -> UserRegistrationResponse:
    """
    Register a new user with comprehensive security validation.
    
    This endpoint implements state-of-the-art user registration with:
    - Advanced password security validation
    - Device fingerprinting and threat detection
    - IP geolocation and reputation scoring
    - Comprehensive input validation and sanitization
    """
    
    with OperationContext("user_registration", logger.logger) as context:
        try:
            # Extract client information
            client_info = get_client_info(http_request)
            context.update_context(email=request.email, client_ip=client_info["ip_address"])
            
            logger.info(f"User registration request for {request.email}")
            
            # Register user through auth service
            result = await auth_service.register_user(
                email=request.email,
                password=request.password,
                ip_address=client_info["ip_address"],
                device_info=client_info["device_info"]
            )
            
            # Create response
            response_data = UserRegistrationResponse(
                success=result.success,
                message=result.message,
                user_id=result.user_id,
                requires_verification=result.requires_additional_verification
            )
            
            # Add version information
            response_dict = response_data.dict()
            response_dict = add_version_info_to_response(response_dict, http_request)
            
            context.log_checkpoint("registration_completed", 
                                 success=result.success,
                                 user_id=result.user_id)
            
            return UserRegistrationResponse(**response_dict)
            
        except AuthServiceError as e:
            context.update_context(error=str(e))
            logger.error(f"Registration failed for {request.email}: {e}")
            
            return create_error_response(
                error_code="AUTH_001",
                request=http_request,
                exception=e,
                user_message="Registration failed. Please check your information and try again."
            )
        except Exception as e:
            context.update_context(error=str(e))
            logger.error(f"Unexpected registration error for {request.email}: {e}")
            
            return create_error_response(
                error_code="GEN_001",
                request=http_request,
                exception=e,
                user_message="Registration failed due to an unexpected error"
            )


@router.post("/login", response_model=UserLoginResponse)
async def login_user(
    request: UserLoginRequest,
    http_request: Request,
    auth_service: AuthService = Depends(get_auth_service)
) -> UserLoginResponse:
    """
    Authenticate user with comprehensive security analysis.
    
    This endpoint implements military-grade authentication with:
    - Progressive delay and account lockout protection
    - Real-time threat detection and behavioral analysis
    - Device fingerprinting and session security
    - IP geolocation and reputation scoring
    """
    
    with OperationContext("user_login", logger.logger) as context:
        try:
            # Extract client information
            client_info = get_client_info(http_request)
            context.update_context(email=request.email, client_ip=client_info["ip_address"])
            
            logger.info(f"User login request for {request.email}")
            
            # Authenticate user through auth service
            result = await auth_service.authenticate_user(
                email=request.email,
                password=request.password,
                ip_address=client_info["ip_address"],
                device_info=client_info["device_info"]
            )
            
            # Create response
            response_data = UserLoginResponse(
                success=result.success,
                message=result.message,
                user_id=result.user_id,
                access_token=result.access_token,
                refresh_token=result.refresh_token,
                expires_in=15 * 60 if result.access_token else None,  # 15 minutes
                session_id=result.session_id,
                security_score=result.security_score
            )
            
            # Add version information
            response_dict = response_data.dict()
            response_dict = add_version_info_to_response(response_dict, http_request)
            
            context.log_checkpoint("login_completed", 
                                 success=result.success,
                                 user_id=result.user_id,
                                 security_score=result.security_score)
            
            return UserLoginResponse(**response_dict)
            
        except AuthServiceError as e:
            context.update_context(error=str(e))
            logger.error(f"Login failed for {request.email}: {e}")
            
            return create_error_response(
                error_code="AUTH_001",
                request=http_request,
                exception=e,
                user_message="Invalid credentials or account temporarily locked"
            )
        except Exception as e:
            context.update_context(error=str(e))
            logger.error(f"Unexpected login error for {request.email}: {e}")
            
            return create_error_response(
                error_code="GEN_001",
                request=http_request,
                exception=e,
                user_message="Authentication failed due to an unexpected error"
            )


@router.post("/refresh-token", response_model=TokenRefreshResponse)
async def refresh_authentication_token(
    request: TokenRefreshRequest,
    http_request: Request,
    auth_service: AuthService = Depends(get_auth_service)
) -> TokenRefreshResponse:
    """
    Refresh authentication tokens with security validation.
    
    This endpoint implements token rotation with refresh token families for security.
    It validates the refresh token, performs security checks, and issues new tokens.
    """
    
    with OperationContext("token_refresh", logger.logger) as context:
        try:
            # Extract client information
            client_info = get_client_info(http_request)
            context.update_context(client_ip=client_info["ip_address"])
            
            logger.info("Token refresh request received")
            
            # Refresh tokens using auth service
            result = await auth_service.refresh_token(
                refresh_token=request.refresh_token,
                ip_address=client_info["ip_address"],
                user_agent=client_info["user_agent"],
                device_info=request.device_info
            )
            
            # Create response
            response_data = TokenRefreshResponse(
                success=result.success,
                message=result.message,
                access_token=result.access_token,
                refresh_token=result.refresh_token,
                expires_in=15 * 60 if result.access_token else None,  # 15 minutes
                session_id=result.session_id,
                security_score=result.security_score
            )
            
            # Add version information
            response_dict = response_data.dict()
            response_dict = add_version_info_to_response(response_dict, http_request)
            
            context.log_checkpoint("token_refresh_completed", 
                                 success=result.success,
                                 security_score=result.security_score)
            
            return TokenRefreshResponse(**response_dict)
            
        except AuthServiceError as e:
            context.update_context(error=str(e))
            logger.error(f"Token refresh failed: {e}")
            
            return create_error_response(
                error_code="AUTH_003",
                request=http_request,
                exception=e,
                user_message="Token refresh failed. Please login again."
            )
        except Exception as e:
            context.update_context(error=str(e))
            logger.error(f"Unexpected token refresh error: {e}")
            
            return create_error_response(
                error_code="GEN_001",
                request=http_request,
                exception=e,
                user_message="Token refresh failed due to an unexpected error"
            )


@router.post("/validate-session", response_model=SessionValidationResponse)
async def validate_user_session(
    request: SessionValidationRequest,
    http_request: Request,
    auth_service: AuthService = Depends(get_auth_service)
) -> SessionValidationResponse:
    """
    Validate a session token with comprehensive security checks.
    
    This endpoint validates JWT access tokens, performs security analysis,
    and returns session validity with security context.
    """
    
    with OperationContext("session_validation", logger.logger) as context:
        try:
            # Extract client information
            client_info = get_client_info(http_request)
            context.update_context(client_ip=client_info["ip_address"])
            
            logger.debug("Session validation request received")
            
            # Validate session using auth service
            result = await auth_service.validate_session(
                access_token=request.access_token,
                ip_address=client_info["ip_address"],
                user_agent=client_info["user_agent"]
            )
            
            # Create response
            response_data = SessionValidationResponse(
                valid=result.success,
                message=result.message,
                user_id=result.user_id,
                session_id=result.session_id,
                security_score=result.security_score,
                requires_refresh=result.requires_additional_verification
            )
            
            # Add version information
            response_dict = response_data.dict()
            response_dict = add_version_info_to_response(response_dict, http_request)
            
            context.log_checkpoint("session_validation_completed", 
                                 valid=result.success,
                                 user_id=result.user_id,
                                 security_score=result.security_score)
            
            return SessionValidationResponse(**response_dict)
            
        except AuthServiceError as e:
            context.update_context(error=str(e))
            logger.error(f"Session validation failed: {e}")
            
            return create_error_response(
                error_code="AUTH_003",
                request=http_request,
                exception=e,
                user_message="Session validation failed"
            )
        except Exception as e:
            context.update_context(error=str(e))
            logger.error(f"Unexpected session validation error: {e}")
            
            return create_error_response(
                error_code="GEN_001",
                request=http_request,
                exception=e,
                user_message="Session validation failed due to an unexpected error"
            )


@router.post("/logout", response_model=LogoutResponse)
async def logout_user_session(
    request: LogoutRequest,
    http_request: Request,
    auth_service: AuthService = Depends(get_auth_service)
) -> LogoutResponse:
    """
    Logout user and invalidate session(s).
    
    This endpoint supports both single session logout and logout from all devices.
    It securely invalidates sessions and cleans up associated data.
    """
    
    with OperationContext("user_logout", logger.logger) as context:
        try:
            context.update_context(session_id=request.session_id, all_devices=request.all_devices)
            
            logger.info(f"Logout request received - all_devices: {request.all_devices}")
            
            # Logout using auth service
            success = await auth_service.logout_user(
                session_id=request.session_id or "",
                user_id=None,  # Will be extracted from session
                all_devices=request.all_devices
            )
            
            # Create response
            response_data = LogoutResponse(
                success=success,
                message="Logout successful" if success else "Logout failed",
                sessions_invalidated=1 if success and not request.all_devices else None
            )
            
            # Add version information
            response_dict = response_data.dict()
            response_dict = add_version_info_to_response(response_dict, http_request)
            
            context.log_checkpoint("logout_completed", success=success)
            
            return LogoutResponse(**response_dict)
            
        except AuthServiceError as e:
            context.update_context(error=str(e))
            logger.error(f"Logout failed: {e}")
            
            return create_error_response(
                error_code="AUTH_003",
                request=http_request,
                exception=e,
                user_message="Logout failed"
            )
        except Exception as e:
            context.update_context(error=str(e))
            logger.error(f"Unexpected logout error: {e}")
            
            return create_error_response(
                error_code="GEN_001",
                request=http_request,
                exception=e,
                user_message="Logout failed due to an unexpected error"
            )


# Password Reset Endpoints

@router.post("/send-password-reset", response_model=PasswordResetRequestResponse)
async def request_password_reset(
    request: PasswordResetRequestRequest,
    http_request: Request,
    auth_service: AuthService = Depends(get_auth_service)
) -> PasswordResetRequestResponse:
    """
    Request password reset with advanced threat protection.
    
    This endpoint implements ultra-secure password reset functionality with:
    - Advanced rate limiting (3 requests per hour per IP)
    - Cryptographically secure code generation
    - IP geolocation and reputation scoring
    - Anti-enumeration protection
    """
    
    with OperationContext("password_reset_request", logger.logger) as context:
        try:
            # Extract client information
            client_info = get_client_info(http_request)
            context.update_context(email=request.email, client_ip=client_info["ip_address"])
            
            logger.info(f"Password reset request for {request.email}")
            
            # Request password reset through auth service
            result = await auth_service.request_password_reset(
                email=request.email,
                ip_address=client_info["ip_address"],
                user_agent=client_info["user_agent"]
            )
            
            # Create response (always success to prevent enumeration)
            response_data = PasswordResetRequestResponse(
                success=True,
                message="If the email address is registered, you will receive a password reset code.",
                threat_score=result.security_score if hasattr(result, 'security_score') else None,
                blocked_until=None  # Don't expose blocking information
            )
            
            # Add version information
            response_dict = response_data.dict()
            response_dict = add_version_info_to_response(response_dict, http_request)
            
            context.log_checkpoint("password_reset_request_completed", 
                                 email=request.email,
                                 success=True)  # Always log as success
            
            return PasswordResetRequestResponse(**response_dict)
            
        except AuthServiceError as e:
            context.update_context(error=str(e))
            logger.error(f"Password reset request failed for {request.email}: {e}")
            
            # Return generic success message to prevent enumeration
            response_data = PasswordResetRequestResponse(
                success=True,
                message="If the email address is registered, you will receive a password reset code."
            )
            
            response_dict = response_data.dict()
            response_dict = add_version_info_to_response(response_dict, http_request)
            
            return PasswordResetRequestResponse(**response_dict)
            
        except Exception as e:
            context.update_context(error=str(e))
            logger.error(f"Unexpected password reset request error for {request.email}: {e}")
            
            return create_error_response(
                error_code="GEN_001",
                request=http_request,
                exception=e,
                user_message="Password reset request could not be processed"
            )


@router.post("/reset-password", response_model=PasswordResetConfirmResponse)
async def confirm_password_reset(
    request: PasswordResetConfirmRequest,
    http_request: Request,
    auth_service: AuthService = Depends(get_auth_service)
) -> PasswordResetConfirmResponse:
    """
    Confirm password reset with security validation.
    
    This endpoint completes the password reset process with:
    - Constant-time code validation
    - Progressive delay for failed attempts
    - Session invalidation and security notifications
    - Comprehensive audit logging
    """
    
    with OperationContext("password_reset_confirm", logger.logger) as context:
        try:
            # Extract client information
            client_info = get_client_info(http_request)
            context.update_context(email=request.email, client_ip=client_info["ip_address"])
            
            logger.info(f"Password reset confirmation for {request.email}")
            
            # Confirm password reset through auth service
            result = await auth_service.confirm_password_reset(
                email=request.email,
                reset_code=request.code,
                new_password=request.new_password,
                ip_address=client_info["ip_address"],
                user_agent=client_info["user_agent"]
            )
            
            # Create response
            response_data = PasswordResetConfirmResponse(
                success=result.success,
                message=result.message,
                user_id=result.user_id if result.success else None,
                sessions_invalidated=result.success,  # Sessions are invalidated on successful reset
                threat_score=result.security_score,
                delay_applied=None  # Don't expose delay information
            )
            
            # Add version information
            response_dict = response_data.dict()
            response_dict = add_version_info_to_response(response_dict, http_request)
            
            context.log_checkpoint("password_reset_confirm_completed", 
                                 success=result.success,
                                 user_id=result.user_id if result.success else None)
            
            return PasswordResetConfirmResponse(**response_dict)
            
        except AuthServiceError as e:
            context.update_context(error=str(e))
            logger.error(f"Password reset confirmation failed for {request.email}: {e}")
            
            return create_error_response(
                error_code="AUTH_001",
                request=http_request,
                exception=e,
                user_message="Password reset failed. Please check your code and try again."
            )
        except Exception as e:
            context.update_context(error=str(e))
            logger.error(f"Unexpected password reset confirmation error for {request.email}: {e}")
            
            return create_error_response(
                error_code="GEN_001",
                request=http_request,
                exception=e,
                user_message="Password reset failed due to an unexpected error"
            )


# Error handling endpoint for testing
@router.get("/test-error/{error_code}")
async def test_error_response(
    error_code: str,
    request: Request
) -> JSONResponse:
    """
    Test endpoint for error response formatting.
    Only available in development environments.
    """
    
    if settings.is_production:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Endpoint not found"
        )
    
    # Create test error response
    return create_error_response(
        error_code=error_code,
        request=request,
        user_message=f"Test error response for code: {error_code}"
    )


# API documentation endpoints
@router.get("/docs/openapi.json")
async def get_openapi_spec(request: Request) -> Dict[str, Any]:
    """
    Get comprehensive OpenAPI specification with security considerations.
    
    This endpoint provides the complete API specification with:
    - Security-focused documentation and examples
    - Comprehensive error response documentation
    - Rate limiting and security guidelines
    - Best practices and compliance information
    """
    
    if settings.is_production:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API documentation not available in production"
        )
    
    from app.utils.api_documentation import generate_comprehensive_openapi_spec
    from app.main import app
    
    return generate_comprehensive_openapi_spec(app, request)


@router.get("/docs/examples")
async def get_api_examples(request: Request) -> Dict[str, Any]:
    """
    Get comprehensive API usage examples.
    
    This endpoint provides detailed examples of API usage including:
    - Complete authentication flows
    - Error handling examples
    - Security best practices
    - Integration guidelines
    """
    
    if settings.is_production:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API examples not available in production"
        )
    
    from app.utils.api_documentation import get_api_usage_examples
    
    examples = get_api_usage_examples()
    
    # Add version information
    examples = add_version_info_to_response(examples, request)
    
    return examples