# Custom Authentication System API Documentation

## Overview

This document provides comprehensive API documentation for the custom authentication system, including security considerations, endpoint specifications, and implementation guidelines.

## Base URL

```
Production: https://api.yourdomain.com/auth
Development: http://localhost:8000/auth
```

## Authentication

All authenticated endpoints require a valid JWT access token in the Authorization header:

```
Authorization: Bearer <access_token>
```

## Security Headers

All API responses include security headers:

```
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-XSS-Protection: 1; mode=block
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'
```

## Rate Limiting

- **Login attempts**: 5 per 15 minutes per IP
- **Password reset**: 3 per hour per IP
- **Registration**: 10 per hour per IP
- **General API**: 1000 per hour per authenticated user

Rate limit headers are included in responses:

```
X-RateLimit-Limit: 5
X-RateLimit-Remaining: 4
X-RateLimit-Reset: 1640995200
```

## Error Handling

### Standard Error Response Format

```json
{
  "error": {
    "code": "AUTH_INVALID_CREDENTIALS",
    "message": "Authentication failed",
    "correlation_id": "uuid-v4-string",
    "timestamp": "2024-01-01T00:00:00Z"
  }
}
```

### Security Error Codes

- `AUTH_INVALID_CREDENTIALS`: Invalid username/password
- `AUTH_ACCOUNT_LOCKED`: Account temporarily locked
- `AUTH_TOKEN_EXPIRED`: Access token has expired
- `AUTH_TOKEN_INVALID`: Invalid or malformed token
- `AUTH_RATE_LIMITED`: Rate limit exceeded
- `AUTH_SUSPICIOUS_ACTIVITY`: Suspicious activity detected
- `AUTH_INSUFFICIENT_PRIVILEGES`: Insufficient permissions

## Endpoints

### 1. User Registration

**POST** `/register`

Register a new user account with comprehensive security validation.

#### Request Body

```json
{
  "email": "user@example.com",
  "password": "SecurePassword123!",
  "device_info": {
    "device_id": "uuid-v4-string",
    "device_name": "iPhone 15 Pro",
    "os": "iOS 17.1",
    "app_version": "1.0.0"
  }
}
```

#### Security Validations

- Email format validation and domain verification
- Password strength validation using zxcvbn (minimum score: 3)
- Breach database checking for compromised passwords
- Device fingerprinting for security tracking
- IP geolocation and reputation scoring

#### Response (201 Created)

```json
{
  "user": {
    "id": "uuid-v4-string",
    "email": "user@example.com",
    "created_at": "2024-01-01T00:00:00Z"
  },
  "tokens": {
    "access_token": "jwt-access-token",
    "refresh_token": "secure-refresh-token",
    "expires_in": 900,
    "token_type": "Bearer"
  },
  "security": {
    "session_id": "uuid-v4-string",
    "device_registered": true,
    "security_score": 95
  }
}
```

#### Security Considerations

- Passwords are hashed using Argon2id with 64MB memory cost
- Device fingerprinting prevents unauthorized access
- IP reputation scoring blocks known malicious sources
- Rate limiting prevents automated registration attacks

### 2. User Login

**POST** `/login`

Authenticate user with advanced threat detection and security monitoring.

#### Request Body

```json
{
  "email": "user@example.com",
  "password": "SecurePassword123!",
  "device_info": {
    "device_id": "uuid-v4-string",
    "device_name": "iPhone 15 Pro",
    "os": "iOS 17.1",
    "app_version": "1.0.0",
    "fingerprint": "device-fingerprint-hash"
  },
  "security_context": {
    "ip_address": "192.168.1.1",
    "user_agent": "Mozilla/5.0...",
    "tls_fingerprint": "tls-fingerprint-hash"
  }
}
```

#### Security Features

- Progressive delay for failed attempts (1s, 2s, 4s, 8s, 16s)
- Account lockout after 5 failed attempts within 15 minutes
- Device fingerprinting and behavioral analysis
- IP geolocation and reputation scoring
- Real-time threat detection with ML-based anomaly detection

#### Response (200 OK)

```json
{
  "user": {
    "id": "uuid-v4-string",
    "email": "user@example.com",
    "last_login": "2024-01-01T00:00:00Z"
  },
  "tokens": {
    "access_token": "jwt-access-token",
    "refresh_token": "secure-refresh-token",
    "expires_in": 900,
    "token_type": "Bearer"
  },
  "session": {
    "session_id": "uuid-v4-string",
    "device_trusted": true,
    "security_score": 98,
    "concurrent_sessions": 2
  }
}
```

#### Error Responses

- **401 Unauthorized**: Invalid credentials
- **423 Locked**: Account temporarily locked
- **429 Too Many Requests**: Rate limit exceeded

### 3. Token Refresh

**POST** `/refresh`

Refresh access token using refresh token with security validation.

#### Request Body

```json
{
  "refresh_token": "secure-refresh-token",
  "device_info": {
    "device_id": "uuid-v4-string",
    "fingerprint": "device-fingerprint-hash"
  }
}
```

#### Security Features

- Refresh token rotation with family invalidation
- Device binding validation
- Suspicious activity detection
- Automatic session cleanup

#### Response (200 OK)

```json
{
  "tokens": {
    "access_token": "new-jwt-access-token",
    "refresh_token": "new-secure-refresh-token",
    "expires_in": 900,
    "token_type": "Bearer"
  },
  "session": {
    "session_id": "uuid-v4-string",
    "security_score": 95
  }
}
```

### 4. Password Reset Request

**POST** `/password-reset/request`

Initiate password reset with advanced security protection.

#### Request Body

```json
{
  "email": "user@example.com",
  "security_context": {
    "ip_address": "192.168.1.1",
    "user_agent": "Mozilla/5.0...",
    "device_fingerprint": "device-fingerprint-hash"
  }
}
```

#### Security Features

- Rate limiting: 3 requests per hour per IP
- IP reputation scoring and geolocation validation
- Anti-enumeration protection (consistent response times)
- Cryptographically secure 8-digit code generation

#### Response (200 OK)

```json
{
  "message": "If the email exists, a reset code has been sent",
  "rate_limit": {
    "remaining": 2,
    "reset_time": "2024-01-01T01:00:00Z"
  }
}
```

### 5. Password Reset Confirmation

**POST** `/password-reset/confirm`

Complete password reset with security validation.

#### Request Body

```json
{
  "email": "user@example.com",
  "reset_code": "12345678",
  "new_password": "NewSecurePassword123!",
  "security_context": {
    "ip_address": "192.168.1.1",
    "user_agent": "Mozilla/5.0..."
  }
}
```

#### Security Features

- Progressive delay for failed attempts (1s, 5s, 15s)
- Constant-time code verification
- Password strength validation
- Session invalidation for all devices
- Temporary IP blocking after 3 failed attempts

#### Response (200 OK)

```json
{
  "message": "Password reset successful",
  "security": {
    "sessions_invalidated": 3,
    "notification_sent": true
  }
}
```

### 6. User Profile

**GET** `/profile`

Retrieve user profile with field-level security.

#### Headers

```
Authorization: Bearer <access_token>
```

#### Response (200 OK)

```json
{
  "user": {
    "id": "uuid-v4-string",
    "email": "user@example.com",
    "created_at": "2024-01-01T00:00:00Z",
    "last_login": "2024-01-01T12:00:00Z",
    "security": {
      "password_changed_at": "2024-01-01T00:00:00Z",
      "active_sessions": 2,
      "security_score": 95
    }
  }
}
```

### 7. Update Profile

**PUT** `/profile`

Update user profile with security validation.

#### Request Body

```json
{
  "email": "newemail@example.com",
  "current_password": "CurrentPassword123!",
  "security_context": {
    "device_id": "uuid-v4-string",
    "ip_address": "192.168.1.1"
  }
}
```

#### Security Features

- Re-authentication required for sensitive fields
- Email verification for email changes
- Input sanitization and validation
- Change approval workflows for critical modifications

### 8. Change Password

**POST** `/password/change`

Change user password with security validation.

#### Request Body

```json
{
  "current_password": "CurrentPassword123!",
  "new_password": "NewSecurePassword123!",
  "invalidate_sessions": true
}
```

#### Security Features

- Current password verification
- Password strength validation using zxcvbn
- Breach database checking
- Optional session invalidation
- Security notification to all registered devices

### 9. Logout

**POST** `/logout`

Secure logout with session cleanup.

#### Request Body

```json
{
  "session_id": "uuid-v4-string",
  "all_devices": false
}
```

#### Response (200 OK)

```json
{
  "message": "Logout successful",
  "sessions_invalidated": 1
}
```

### 10. Session Management

**GET** `/sessions`

List active sessions for the authenticated user.

#### Response (200 OK)

```json
{
  "sessions": [
    {
      "session_id": "uuid-v4-string",
      "device_name": "iPhone 15 Pro",
      "ip_address": "192.168.1.1",
      "location": "San Francisco, CA",
      "created_at": "2024-01-01T00:00:00Z",
      "last_accessed": "2024-01-01T12:00:00Z",
      "is_current": true,
      "security_score": 95
    }
  ]
}
```

**DELETE** `/sessions/{session_id}`

Terminate a specific session.

## Security Best Practices

### For Developers

1. **Always validate JWT tokens** on protected endpoints
2. **Use HTTPS only** in production environments
3. **Implement proper error handling** without information disclosure
4. **Log security events** with appropriate detail levels
5. **Monitor rate limits** and implement circuit breakers
6. **Validate all input data** using strict schemas
7. **Use secure headers** for all responses

### For Frontend Integration

1. **Store tokens securely** using secure storage mechanisms
2. **Implement automatic token refresh** with proper error handling
3. **Use certificate pinning** for API communications
4. **Implement proper logout** with token cleanup
5. **Handle network errors gracefully** without exposing sensitive data
6. **Validate server certificates** and implement certificate pinning
7. **Use secure communication channels** only

### For Mobile Applications

1. **Implement device attestation** and root/jailbreak detection
2. **Use secure keychain/keystore** for token storage
3. **Implement certificate pinning** for network security
4. **Add request signing** for critical operations
5. **Implement secure memory cleanup** on logout
6. **Use biometric authentication** when available
7. **Implement anti-tampering protection** for the application

## Monitoring and Alerting

### Security Metrics

- Failed login attempts per IP/user
- Account lockout events
- Suspicious activity scores
- Token refresh patterns
- Geographic anomalies
- Device fingerprint changes

### Alert Conditions

- **Critical**: Multiple failed logins from new locations
- **High**: Account lockout events
- **Medium**: Unusual login patterns
- **Low**: New device registrations

## Compliance

This API implementation complies with:

- OWASP Application Security Verification Standard (ASVS) Level 3
- NIST Cybersecurity Framework
- GDPR data protection requirements
- SOC 2 Type II security controls
- ISO 27001 security standards

## Support

For technical support or security concerns:

- Email: security@yourdomain.com
- Emergency: security-emergency@yourdomain.com
- Documentation: https://docs.yourdomain.com/auth
