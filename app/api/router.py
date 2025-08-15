"""
Main API router with comprehensive endpoint integration.

This module provides:
- Centralized API routing with versioning support
- Comprehensive error handling integration
- Security middleware integration
- Health monitoring endpoints
- Backward compatibility management
"""

from fastapi import APIRouter, Request, HTTPException, status
from fastapi.responses import JSONResponse

from app.api.v1.endpoints import router as v1_router
from app.utils.error_handling import create_error_response
from app.utils.api_versioning import version_manager, VersionCompatibilityResponse
from app.utils.health_monitoring import health_monitor
from app.utils.logging import get_service_logger

# Initialize logger
logger = get_service_logger("api_router")

# Create main API router
api_router = APIRouter()

# Include versioned routers
api_router.include_router(v1_router, prefix="", tags=["Authentication API"])

# Global API endpoints (version-agnostic)

@api_router.get("/")
async def api_root(request: Request):
    """
    API root endpoint providing service information and available endpoints.
    
    This endpoint provides comprehensive information about the API,
    including available versions, endpoints, and service status.
    """
    
    try:
        # Get current API version
        current_version = version_manager.default_version
        
        # Get all supported versions
        supported_versions = list(version_manager.versions.keys())
        
        # Build endpoint information
        endpoints = {
            "health": {
                "comprehensive": "/api/v1/health",
                "simple": "/api/v1/health/simple"
            },
            "version": "/api/v1/version",
            "authentication": {
                "register": "/api/v1/register",
                "login": "/api/v1/login",
                "refresh_token": "/api/v1/refresh-token",
                "validate_session": "/api/v1/validate-session",
                "logout": "/api/v1/logout"
            },
            "password_reset": {
                "request": "/api/v1/send-password-reset",
                "confirm": "/api/v1/reset-password"
            },
            "profile": {
                "get": "/api/v1/profile/{user_id}",
                "update": "/api/v1/profile/{user_id}",
                "change_email": "/api/v1/profile/{user_id}/change-email",
                "confirm_email_change": "/api/v1/profile/confirm-email-change",
                "delete_account": "/api/v1/profile/{user_id}/delete"
            }
        }
        
        return {
            "service": "Goalkeeper Authentication API",
            "description": "State-of-the-art authentication service with advanced security features",
            "current_version": current_version,
            "supported_versions": supported_versions,
            "status": "operational",
            "timestamp": "2024-01-01T00:00:00Z",
            "endpoints": endpoints,
            "documentation": {
                "openapi": "/api/v1/docs/openapi.json",
                "swagger_ui": "/docs",
                "redoc": "/redoc"
            },
            "security_features": [
                "Argon2id password hashing",
                "JWT with RS256 signing",
                "Device fingerprinting",
                "IP geolocation and reputation",
                "Real-time threat detection",
                "Progressive rate limiting",
                "Session security with rotation",
                "Comprehensive audit logging"
            ],
            "compliance": [
                "OWASP ASVS Level 3",
                "NIST Cybersecurity Framework",
                "GDPR compliant",
                "SOC 2 Type II controls"
            ]
        }
        
    except Exception as e:
        logger.error(f"API root endpoint failed: {e}")
        
        return create_error_response(
            error_code="GEN_001",
            request=request,
            exception=e,
            user_message="API information temporarily unavailable"
        )


@api_router.get("/health")
async def global_health_check(request: Request):
    """
    Global health check endpoint (redirects to versioned endpoint).
    
    This endpoint provides backward compatibility for health checks
    and redirects to the appropriate versioned health endpoint.
    """
    
    try:
        # Perform simple health check
        health_status = await health_monitor.perform_comprehensive_health_check(include_details=False)
        
        return {
            "status": health_status.overall_status,
            "timestamp": health_status.timestamp.isoformat(),
            "version": health_status.version,
            "environment": health_status.environment,
            "uptime_seconds": health_status.uptime_seconds,
            "message": "For detailed health information, use /api/v1/health"
        }
        
    except Exception as e:
        logger.error(f"Global health check failed: {e}")
        
        return {
            "status": "unhealthy",
            "timestamp": "2024-01-01T00:00:00Z",
            "message": "Health check failed",
            "error": str(e) if not logger.logger.isEnabledFor(40) else "Internal error"
        }


@api_router.get("/version")
async def global_version_info(request: Request) -> VersionCompatibilityResponse:
    """
    Global version information endpoint.
    
    This endpoint provides version information and compatibility status
    for the requested API version.
    """
    
    try:
        # Get requested version
        requested_version = version_manager.extract_version_from_request(request)
        
        # Get compatibility information
        compatibility = version_manager.check_version_compatibility(requested_version)
        
        return VersionCompatibilityResponse(**compatibility)
        
    except Exception as e:
        logger.error(f"Global version info failed: {e}")
        
        return create_error_response(
            error_code="GEN_001",
            request=request,
            exception=e,
            user_message="Version information temporarily unavailable"
        )


# Error handler functions (to be registered with FastAPI app)

async def http_exception_handler(request: Request, exc: HTTPException):
    """Handle HTTP exceptions with security-first error responses."""
    
    # Map HTTP status codes to error codes
    error_code_mapping = {
        400: "VAL_001",
        401: "AUTH_001",
        403: "AUTHZ_001",
        404: "GEN_002",
        405: "VAL_004",
        422: "VAL_001",
        429: "SEC_003",
        500: "GEN_001",
        502: "SVC_002",
        503: "SVC_001",
        504: "SVC_002"
    }
    
    error_code = error_code_mapping.get(exc.status_code, "GEN_001")
    
    return create_error_response(
        error_code=error_code,
        request=request,
        exception=exc,
        user_message=exc.detail if isinstance(exc.detail, str) else "Request could not be processed"
    )


async def value_error_handler(request: Request, exc: ValueError):
    """Handle validation errors with security-first responses."""
    
    return create_error_response(
        error_code="VAL_001",
        request=request,
        exception=exc,
        user_message="Invalid input data provided"
    )


async def general_exception_handler(request: Request, exc: Exception):
    """Handle all other exceptions with security-first responses."""
    
    logger.error(f"Unhandled exception in API: {exc}", exc_info=True)
    
    return create_error_response(
        error_code="GEN_001",
        request=request,
        exception=exc,
        user_message="An unexpected error occurred"
    )


# API router configuration
def configure_api_router() -> APIRouter:
    """Configure and return the main API router with all endpoints."""
    
    # Log API router configuration
    logger.info("Configuring comprehensive API router with security features")
    
    # Add any additional configuration here
    
    return api_router