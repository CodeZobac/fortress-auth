"""Response models for the email service API."""

from datetime import datetime
from typing import Optional, Dict, Any, List

from pydantic import BaseModel, Field


class EmailResponse(BaseModel):
    """Response model for email sending operations."""
    
    success: bool = Field(..., description="Whether email was sent successfully")
    message: str = Field(..., description="Response message")
    message_id: Optional[str] = Field(None, description="Azure message ID if successful")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class CodeValidationResponse(BaseModel):
    """Response model for authentication code validation."""
    
    valid: bool = Field(..., description="Whether code is valid")
    user_id: Optional[str] = Field(None, description="User ID if code is valid")
    message: str = Field(..., description="Validation result message")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class PasswordResetResponse(BaseModel):
    """Response model for password reset operations."""
    
    success: bool = Field(..., description="Whether password was reset successfully")
    message: str = Field(..., description="Response message")
    user_id: Optional[str] = Field(None, description="User ID if reset was successful")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class PasswordResetRequestResponse(BaseModel):
    """Response model for password reset request operations."""
    
    success: bool = Field(..., description="Whether reset request was processed successfully")
    message: str = Field(..., description="Response message")
    threat_score: Optional[int] = Field(None, description="Security threat score (0-100)")
    blocked_until: Optional[datetime] = Field(None, description="Time until IP block expires")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class PasswordResetConfirmResponse(BaseModel):
    """Response model for password reset confirmation operations."""
    
    success: bool = Field(..., description="Whether password reset was completed successfully")
    message: str = Field(..., description="Response message")
    user_id: Optional[str] = Field(None, description="User ID if reset was successful")
    sessions_invalidated: bool = Field(default=False, description="Whether user sessions were invalidated")
    threat_score: Optional[int] = Field(None, description="Security threat score (0-100)")
    delay_applied: Optional[float] = Field(None, description="Progressive delay applied in seconds")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class HealthResponse(BaseModel):
    """Response model for health check endpoint."""
    
    status: str = Field(..., description="Service health status")
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="Health check timestamp")
    version: str = Field(default="0.1.0", description="Service version")
    environment: str = Field(..., description="Current environment")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class ErrorResponse(BaseModel):
    """Response model for error cases."""
    
    error: bool = Field(default=True, description="Indicates this is an error response")
    error_type: str = Field(..., description="Category of error")
    message: str = Field(..., description="Human-readable error message")
    details: Optional[dict] = Field(None, description="Additional error details")
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="Error timestamp")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class UserRegistrationResponse(BaseModel):
    """Response model for user registration."""
    
    success: bool = Field(..., description="Whether registration was successful")
    message: str = Field(..., description="Response message")
    user_id: Optional[str] = Field(None, description="User ID if registration successful")
    requires_verification: bool = Field(default=True, description="Whether email verification is required")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class UserLoginResponse(BaseModel):
    """Response model for user login."""
    
    success: bool = Field(..., description="Whether login was successful")
    message: str = Field(..., description="Response message")
    user_id: Optional[str] = Field(None, description="User ID if login successful")
    access_token: Optional[str] = Field(None, description="JWT access token")
    refresh_token: Optional[str] = Field(None, description="JWT refresh token")
    expires_in: Optional[int] = Field(None, description="Token expiration time in seconds")
    session_id: Optional[str] = Field(None, description="Session identifier")
    security_score: Optional[int] = Field(None, description="Security risk score (0-100)")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class TokenRefreshResponse(BaseModel):
    """Response model for token refresh operations."""
    
    success: bool = Field(..., description="Whether token refresh was successful")
    message: str = Field(..., description="Response message")
    access_token: Optional[str] = Field(None, description="New JWT access token")
    refresh_token: Optional[str] = Field(None, description="New JWT refresh token")
    expires_in: Optional[int] = Field(None, description="Token expiration time in seconds")
    session_id: Optional[str] = Field(None, description="New session identifier")
    security_score: Optional[int] = Field(None, description="Security risk score (0-100)")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class SessionValidationResponse(BaseModel):
    """Response model for session validation operations."""
    
    valid: bool = Field(..., description="Whether session is valid")
    message: str = Field(..., description="Validation result message")
    user_id: Optional[str] = Field(None, description="User ID if session is valid")
    session_id: Optional[str] = Field(None, description="Session identifier")
    security_score: Optional[int] = Field(None, description="Security risk score (0-100)")
    requires_refresh: bool = Field(default=False, description="Whether token refresh is needed")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class LogoutResponse(BaseModel):
    """Response model for logout operations."""
    
    success: bool = Field(..., description="Whether logout was successful")
    message: str = Field(..., description="Response message")
    sessions_invalidated: Optional[int] = Field(None, description="Number of sessions invalidated")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class UserSessionsResponse(BaseModel):
    """Response model for user sessions listing."""
    
    success: bool = Field(..., description="Whether request was successful")
    message: str = Field(..., description="Response message")
    sessions: list = Field(default_factory=list, description="List of active sessions")
    total_sessions: int = Field(default=0, description="Total number of active sessions")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class ProfileResponse(BaseModel):
    """Response model for profile retrieval."""
    
    success: bool = Field(..., description="Whether request was successful")
    profile: Optional[Dict[str, Any]] = Field(None, description="User profile data")
    security_score: Optional[int] = Field(None, description="Security risk score (0-100)")
    last_updated: Optional[datetime] = Field(None, description="Last profile update timestamp")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class ProfileUpdateResponse(BaseModel):
    """Response model for profile updates."""
    
    success: bool = Field(..., description="Whether update was successful")
    message: str = Field(..., description="Response message")
    requires_reauth: bool = Field(default=False, description="Whether re-authentication is required")
    approval_required: bool = Field(default=False, description="Whether approval workflow is required")
    approval_id: Optional[str] = Field(None, description="Approval request ID if required")
    updated_fields: List[str] = Field(default_factory=list, description="List of updated fields")
    security_score: Optional[int] = Field(None, description="Security risk score (0-100)")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class EmailChangeResponse(BaseModel):
    """Response model for email change requests."""
    
    success: bool = Field(..., description="Whether request was successful")
    message: str = Field(..., description="Response message")
    expires_in_hours: Optional[int] = Field(None, description="Token expiration time in hours")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class EmailChangeConfirmResponse(BaseModel):
    """Response model for email change confirmation."""
    
    success: bool = Field(..., description="Whether confirmation was successful")
    message: str = Field(..., description="Response message")
    new_email: Optional[str] = Field(None, description="New email address")
    sessions_invalidated: bool = Field(default=False, description="Whether sessions were invalidated")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class AccountDeletionResponse(BaseModel):
    """Response model for account deletion."""
    
    success: bool = Field(..., description="Whether deletion was successful")
    message: str = Field(..., description="Response message")
    deletion_timestamp: Optional[datetime] = Field(None, description="Deletion timestamp")
    compliance_reference: Optional[str] = Field(None, description="Compliance reference ID")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }