"""
Comprehensive API documentation with security considerations.

This module provides:
- OpenAPI specification generation with security focus
- Security-aware documentation and examples
- API usage guidelines and best practices
- Error response documentation
- Authentication flow documentation
"""

from typing import Dict, Any, List, Optional
from datetime import datetime

from fastapi import Request
from fastapi.openapi.utils import get_openapi

from app.utils.api_versioning import get_api_version
from app.config import settings


def generate_comprehensive_openapi_spec(app, request: Request) -> Dict[str, Any]:
    """
    Generate comprehensive OpenAPI specification with security considerations.
    
    This function creates a detailed API specification that includes:
    - Security schemes and requirements
    - Detailed error response documentation
    - Security best practices and guidelines
    - Rate limiting and throttling information
    """
    
    # Get API version
    api_version = get_api_version(request)
    
    # Generate base OpenAPI spec
    openapi_spec = get_openapi(
        title="Goalkeeper Authentication API",
        version=api_version,
        description=_get_api_description(),
        routes=app.routes,
    )
    
    # Add security-focused enhancements
    openapi_spec = _enhance_security_documentation(openapi_spec)
    
    # Add comprehensive error documentation
    openapi_spec = _add_error_documentation(openapi_spec)
    
    # Add rate limiting documentation
    openapi_spec = _add_rate_limiting_documentation(openapi_spec)
    
    # Add security best practices
    openapi_spec = _add_security_guidelines(openapi_spec)
    
    return openapi_spec


def _get_api_description() -> str:
    """Get comprehensive API description."""
    
    return """
# Goalkeeper Authentication API

A state-of-the-art authentication service with advanced security features designed for modern applications.

## Security Features

This API implements military-grade security with the following features:

### Cryptographic Security
- **Argon2id Password Hashing**: Memory-hard password hashing with 64MB memory cost
- **RS256 JWT Tokens**: RSA-based JWT signing with 2048-bit keys
- **AES-256-GCM Encryption**: Field-level encryption for sensitive data
- **CSPRNG Token Generation**: Cryptographically secure random token generation

### Threat Protection
- **Real-time Threat Detection**: AI-powered anomaly detection and behavioral analysis
- **IP Reputation Scoring**: Geolocation and reputation-based risk assessment
- **Device Fingerprinting**: Advanced device identification and tracking
- **Progressive Rate Limiting**: Adaptive rate limiting with CAPTCHA challenges

### Session Security
- **Secure Session Management**: Device-bound sessions with automatic rotation
- **Token Families**: Refresh token rotation with family invalidation
- **Concurrent Session Limiting**: Maximum 3 sessions per user with device management
- **Automatic Session Cleanup**: Secure session termination and cleanup

### Monitoring and Compliance
- **Comprehensive Audit Logging**: Tamper-proof logging with hash chains
- **Security Incident Response**: Automated threat response and alerting
- **OWASP ASVS Level 3**: Full compliance with OWASP security standards
- **GDPR Compliance**: Data protection and privacy by design

## Authentication Flow

1. **Registration**: Create account with email verification
2. **Login**: Authenticate with email/password and receive JWT tokens
3. **Token Refresh**: Rotate tokens using refresh token
4. **Session Validation**: Validate access tokens for protected resources
5. **Logout**: Securely terminate sessions

## Error Handling

All API endpoints return consistent error responses with:
- Security-first error messages that prevent information disclosure
- Structured error codes for programmatic handling
- Correlation IDs for request tracking
- Threat scoring and security context

## Rate Limiting

API endpoints are protected with adaptive rate limiting:
- **Authentication**: 5 attempts per 15 minutes per IP
- **Password Reset**: 3 requests per hour per IP
- **General API**: 100 requests per minute per IP
- **Burst Protection**: 20 requests burst limit

## Security Headers

All responses include comprehensive security headers:
- Content Security Policy (CSP)
- HTTP Strict Transport Security (HSTS)
- X-Frame-Options for clickjacking protection
- X-Content-Type-Options for MIME sniffing protection

## Best Practices

### Client Implementation
- Always use HTTPS for API communication
- Implement certificate pinning for mobile apps
- Store tokens securely (encrypted storage)
- Implement automatic token refresh
- Handle rate limiting gracefully

### Security Considerations
- Never log or expose sensitive data
- Implement proper error handling
- Use correlation IDs for debugging
- Monitor for security events
- Follow OWASP security guidelines
"""


def _enhance_security_documentation(openapi_spec: Dict[str, Any]) -> Dict[str, Any]:
    """Enhance OpenAPI spec with security documentation."""
    
    # Add security schemes
    openapi_spec["components"]["securitySchemes"] = {
        "BearerAuth": {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
            "description": "JWT access token obtained from login endpoint"
        },
        "RefreshToken": {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
            "description": "JWT refresh token for token rotation"
        }
    }
    
    # Add global security requirements
    openapi_spec["security"] = [
        {"BearerAuth": []}
    ]
    
    # Add security extensions
    openapi_spec["x-security-features"] = {
        "authentication": [
            "Argon2id password hashing",
            "JWT with RS256 signing",
            "Progressive account lockout",
            "Device fingerprinting"
        ],
        "authorization": [
            "Role-based access control",
            "Session-based authorization",
            "Resource-level permissions"
        ],
        "protection": [
            "Real-time threat detection",
            "IP reputation scoring",
            "Rate limiting and throttling",
            "CAPTCHA challenges"
        ],
        "monitoring": [
            "Comprehensive audit logging",
            "Security event correlation",
            "Automated incident response",
            "Performance monitoring"
        ]
    }
    
    return openapi_spec


def _add_error_documentation(openapi_spec: Dict[str, Any]) -> Dict[str, Any]:
    """Add comprehensive error response documentation."""
    
    # Define error response schemas
    error_schemas = {
        "SecurityErrorResponse": {
            "type": "object",
            "properties": {
                "error": {
                    "type": "boolean",
                    "example": True,
                    "description": "Indicates this is an error response"
                },
                "error_code": {
                    "type": "string",
                    "example": "AUTH_001",
                    "description": "Internal error code for tracking and handling"
                },
                "message": {
                    "type": "string",
                    "example": "Invalid credentials provided",
                    "description": "Safe user-facing error message"
                },
                "timestamp": {
                    "type": "string",
                    "format": "date-time",
                    "example": "2024-01-01T12:00:00Z",
                    "description": "Error timestamp in ISO 8601 format"
                },
                "correlation_id": {
                    "type": "string",
                    "example": "550e8400-e29b-41d4-a716-446655440000",
                    "description": "Request correlation ID for tracking"
                }
            },
            "required": ["error", "error_code", "message", "timestamp", "correlation_id"]
        }
    }
    
    # Add error schemas to components
    if "components" not in openapi_spec:
        openapi_spec["components"] = {}
    if "schemas" not in openapi_spec["components"]:
        openapi_spec["components"]["schemas"] = {}
    
    openapi_spec["components"]["schemas"].update(error_schemas)
    
    # Add error code documentation
    openapi_spec["x-error-codes"] = {
        "authentication": {
            "AUTH_001": "Invalid credentials provided",
            "AUTH_002": "Account is temporarily locked",
            "AUTH_003": "Authentication token is invalid or expired",
            "AUTH_004": "Multi-factor authentication required",
            "AUTH_005": "Account verification required"
        },
        "authorization": {
            "AUTHZ_001": "Access denied for requested resource",
            "AUTHZ_002": "Insufficient permissions for this operation",
            "AUTHZ_003": "Session has expired, please login again"
        },
        "validation": {
            "VAL_001": "Invalid input data provided",
            "VAL_002": "Required field is missing",
            "VAL_003": "Input data exceeds maximum allowed size",
            "VAL_004": "Invalid data format or type"
        },
        "security": {
            "SEC_001": "Suspicious activity detected",
            "SEC_002": "Request blocked by security policy",
            "SEC_003": "Rate limit exceeded",
            "SEC_004": "Request signature validation failed",
            "SEC_005": "Potential security threat detected"
        },
        "service": {
            "SVC_001": "Service temporarily unavailable",
            "SVC_002": "External service communication failed",
            "SVC_003": "Database operation failed",
            "SVC_004": "Configuration error detected"
        },
        "general": {
            "GEN_001": "An unexpected error occurred",
            "GEN_002": "Request could not be processed"
        }
    }
    
    return openapi_spec


def _add_rate_limiting_documentation(openapi_spec: Dict[str, Any]) -> Dict[str, Any]:
    """Add rate limiting documentation."""
    
    openapi_spec["x-rate-limiting"] = {
        "description": "API endpoints are protected with adaptive rate limiting",
        "policies": {
            "authentication": {
                "login": {
                    "limit": "5 attempts per 15 minutes per IP",
                    "lockout": "30 minutes after 5 failed attempts",
                    "progressive_delay": "Exponential backoff on failures"
                },
                "registration": {
                    "limit": "3 registrations per hour per IP",
                    "verification": "Email verification required"
                }
            },
            "password_reset": {
                "request": {
                    "limit": "3 requests per hour per IP",
                    "cooldown": "5 minutes between requests"
                },
                "confirm": {
                    "limit": "3 attempts per code",
                    "progressive_delay": "1s, 5s, 15s delays on failures"
                }
            },
            "general": {
                "api_calls": {
                    "limit": "100 requests per minute per IP",
                    "burst": "20 requests burst limit",
                    "captcha": "CAPTCHA challenge after 15 requests/minute"
                }
            }
        },
        "headers": {
            "X-RateLimit-Limit": "Maximum requests allowed in time window",
            "X-RateLimit-Remaining": "Remaining requests in current window",
            "X-RateLimit-Reset": "Time when rate limit window resets",
            "Retry-After": "Seconds to wait before retrying (when rate limited)"
        }
    }
    
    return openapi_spec


def _add_security_guidelines(openapi_spec: Dict[str, Any]) -> Dict[str, Any]:
    """Add security guidelines and best practices."""
    
    openapi_spec["x-security-guidelines"] = {
        "client_implementation": {
            "transport_security": [
                "Always use HTTPS for API communication",
                "Implement certificate pinning for mobile applications",
                "Validate SSL/TLS certificates properly",
                "Use secure HTTP headers"
            ],
            "token_management": [
                "Store tokens in secure, encrypted storage",
                "Implement automatic token refresh",
                "Clear tokens on logout or app termination",
                "Never log or expose tokens in client code"
            ],
            "error_handling": [
                "Handle rate limiting gracefully with exponential backoff",
                "Use correlation IDs for debugging and support",
                "Implement proper retry logic for transient errors",
                "Never expose sensitive error details to users"
            ],
            "security_monitoring": [
                "Monitor for security events and anomalies",
                "Implement client-side threat detection",
                "Report security incidents to the API",
                "Keep security libraries and dependencies updated"
            ]
        },
        "server_integration": {
            "authentication": [
                "Validate JWT tokens on every protected request",
                "Check token expiration and signature",
                "Implement proper session management",
                "Use secure session storage"
            ],
            "authorization": [
                "Implement role-based access control",
                "Validate permissions for each resource",
                "Use principle of least privilege",
                "Audit authorization decisions"
            ],
            "monitoring": [
                "Log all security-relevant events",
                "Monitor for suspicious patterns",
                "Implement automated alerting",
                "Maintain audit trails for compliance"
            ]
        },
        "compliance": {
            "standards": [
                "OWASP Application Security Verification Standard (ASVS) Level 3",
                "NIST Cybersecurity Framework",
                "ISO 27001 security controls",
                "SOC 2 Type II compliance"
            ],
            "data_protection": [
                "GDPR compliance for EU users",
                "CCPA compliance for California users",
                "Data minimization and purpose limitation",
                "Right to erasure and data portability"
            ]
        }
    }
    
    return openapi_spec


def get_api_usage_examples() -> Dict[str, Any]:
    """Get comprehensive API usage examples."""
    
    return {
        "authentication_flow": {
            "description": "Complete authentication flow example",
            "steps": [
                {
                    "step": 1,
                    "action": "Register new user",
                    "endpoint": "POST /api/v1/register",
                    "request": {
                        "email": "user@example.com",
                        "password": "SecurePassword123!",
                        "device_info": {
                            "user_agent": "MyApp/1.0",
                            "platform": "iOS"
                        }
                    },
                    "response": {
                        "success": True,
                        "message": "Registration successful",
                        "user_id": "550e8400-e29b-41d4-a716-446655440000",
                        "requires_verification": True
                    }
                },
                {
                    "step": 2,
                    "action": "Login user",
                    "endpoint": "POST /api/v1/login",
                    "request": {
                        "email": "user@example.com",
                        "password": "SecurePassword123!",
                        "device_info": {
                            "user_agent": "MyApp/1.0",
                            "platform": "iOS"
                        }
                    },
                    "response": {
                        "success": True,
                        "message": "Login successful",
                        "user_id": "550e8400-e29b-41d4-a716-446655440000",
                        "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
                        "refresh_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
                        "expires_in": 900,
                        "session_id": "session_123",
                        "security_score": 95
                    }
                },
                {
                    "step": 3,
                    "action": "Refresh tokens",
                    "endpoint": "POST /api/v1/refresh-token",
                    "request": {
                        "refresh_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
                        "device_info": {
                            "user_agent": "MyApp/1.0",
                            "platform": "iOS"
                        }
                    },
                    "response": {
                        "success": True,
                        "message": "Tokens refreshed successfully",
                        "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
                        "refresh_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
                        "expires_in": 900,
                        "session_id": "session_124",
                        "security_score": 95
                    }
                }
            ]
        },
        "error_handling": {
            "description": "Error handling examples",
            "examples": [
                {
                    "scenario": "Invalid credentials",
                    "request": {
                        "email": "user@example.com",
                        "password": "wrongpassword"
                    },
                    "response": {
                        "error": True,
                        "error_code": "AUTH_001",
                        "message": "Invalid credentials provided",
                        "timestamp": "2024-01-01T12:00:00Z",
                        "correlation_id": "550e8400-e29b-41d4-a716-446655440000"
                    }
                },
                {
                    "scenario": "Rate limit exceeded",
                    "response": {
                        "error": True,
                        "error_code": "SEC_003",
                        "message": "Rate limit exceeded",
                        "timestamp": "2024-01-01T12:00:00Z",
                        "correlation_id": "550e8400-e29b-41d4-a716-446655440000"
                    },
                    "headers": {
                        "X-RateLimit-Limit": "5",
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": "1640995200",
                        "Retry-After": "900"
                    }
                }
            ]
        }
    }