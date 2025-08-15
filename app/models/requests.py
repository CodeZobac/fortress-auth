"""Request models for the email service API."""

from pydantic import BaseModel, Field, EmailStr, validator
from typing import Optional, Dict, Any

from .auth_code import AuthCodeType


class EmailRequest(BaseModel):
    """Request model for sending emails."""
    
    email: EmailStr = Field(..., description="Recipient email address")
    user_id: str = Field(..., description="User ID for the recipient")
    
    @validator('user_id')
    def validate_user_id(cls, v):
        """Validate user_id is not empty."""
        if not v or not v.strip():
            raise ValueError("user_id cannot be empty")
        return v.strip()


class CodeValidationRequest(BaseModel):
    """Request model for validating authentication codes."""
    
    code: str = Field(..., description="Authentication code to validate")
    code_type: AuthCodeType = Field(..., description="Type of code to validate")
    
    @validator('code')
    def validate_code(cls, v):
        """Validate code is not empty and has reasonable length."""
        if not v or not v.strip():
            raise ValueError("code cannot be empty")
        
        code = v.strip()
        if len(code) < 8:
            raise ValueError("code must be at least 8 characters long")
        if len(code) > 64:
            raise ValueError("code must be at most 64 characters long")
        
        return code
    
    class Config:
        """Pydantic configuration."""
        use_enum_values = True


class PasswordResetRequest(BaseModel):
    """Request model for resetting passwords with authentication code."""
    
    code: str = Field(..., description="Authentication code from password reset email")
    new_password: str = Field(..., description="New password to set")
    
    @validator('code')
    def validate_code(cls, v):
        """Validate code is not empty and has reasonable length."""
        if not v or not v.strip():
            raise ValueError("code cannot be empty")
        
        code = v.strip()
        if len(code) < 8:
            raise ValueError("code must be at least 8 characters long")
        if len(code) > 64:
            raise ValueError("code must be at most 64 characters long")
        
        return code
    
    @validator('new_password')
    def validate_password(cls, v):
        """Validate password meets security requirements."""
        if not v or len(v) < 8:
            raise ValueError("password must be at least 8 characters long")
        if len(v) > 128:
            raise ValueError("password must be at most 128 characters long")
        
        # Check for basic password requirements
        has_lower = any(c.islower() for c in v)
        has_upper = any(c.isupper() for c in v)
        has_digit = any(c.isdigit() for c in v)
        
        if not (has_lower and has_upper and has_digit):
            raise ValueError("password must contain at least one lowercase letter, one uppercase letter, and one digit")
        
        return v


class PasswordResetRequestRequest(BaseModel):
    """Request model for requesting password reset with enhanced security."""
    
    email: EmailStr = Field(..., description="User email address")
    device_info: Optional[Dict[str, Any]] = Field(None, description="Device fingerprinting information")
    
    @validator('email')
    def validate_email(cls, v):
        """Validate email format."""
        if not v or not v.strip():
            raise ValueError("email cannot be empty")
        return v.strip().lower()


class PasswordResetConfirmRequest(BaseModel):
    """Request model for confirming password reset with enhanced security."""
    
    code: str = Field(..., description="8-digit authentication code from password reset email")
    new_password: str = Field(..., description="New password to set")
    device_info: Optional[Dict[str, Any]] = Field(None, description="Device fingerprinting information")
    
    @validator('code')
    def validate_code(cls, v):
        """Validate 8-digit reset code."""
        if not v or not v.strip():
            raise ValueError("code cannot be empty")
        
        code = v.strip()
        if len(code) != 8:
            raise ValueError("code must be exactly 8 digits")
        
        if not code.isdigit():
            raise ValueError("code must contain only digits")
        
        return code
    
    @validator('new_password')
    def validate_password(cls, v):
        """Validate password meets enhanced security requirements."""
        if not v or len(v) < 12:
            raise ValueError("password must be at least 12 characters long")
        if len(v) > 128:
            raise ValueError("password must be at most 128 characters long")
        
        # Check for enhanced password requirements
        has_lower = any(c.islower() for c in v)
        has_upper = any(c.isupper() for c in v)
        has_digit = any(c.isdigit() for c in v)
        has_symbol = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in v)
        
        if not (has_lower and has_upper and has_digit and has_symbol):
            raise ValueError("password must contain at least one lowercase letter, one uppercase letter, one digit, and one special character")
        
        return v


class UserRegistrationRequest(BaseModel):
    """Request model for user registration."""
    
    email: EmailStr = Field(..., description="User email address")
    password: str = Field(..., description="User password")
    device_info: Optional[Dict[str, Any]] = Field(None, description="Device fingerprinting information")
    
    @validator('password')
    def validate_password(cls, v):
        """Validate password meets security requirements."""
        if not v or len(v) < 12:
            raise ValueError("password must be at least 12 characters long")
        if len(v) > 128:
            raise ValueError("password must be at most 128 characters long")
        
        # Check for basic password requirements
        has_lower = any(c.islower() for c in v)
        has_upper = any(c.isupper() for c in v)
        has_digit = any(c.isdigit() for c in v)
        has_symbol = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in v)
        
        if not (has_lower and has_upper and has_digit and has_symbol):
            raise ValueError("password must contain at least one lowercase letter, one uppercase letter, one digit, and one special character")
        
        return v


class UserLoginRequest(BaseModel):
    """Request model for user login."""
    
    email: EmailStr = Field(..., description="User email address")
    password: str = Field(..., description="User password")
    device_info: Optional[Dict[str, Any]] = Field(None, description="Device fingerprinting information")
    
    @validator('password')
    def validate_password(cls, v):
        """Validate password is not empty."""
        if not v:
            raise ValueError("password cannot be empty")
        return v


class TokenRefreshRequest(BaseModel):
    """Request model for refreshing authentication tokens."""
    
    refresh_token: str = Field(..., description="JWT refresh token")
    device_info: Optional[Dict[str, Any]] = Field(None, description="Device fingerprinting information")
    
    @validator('refresh_token')
    def validate_refresh_token(cls, v):
        """Validate refresh token is not empty."""
        if not v or not v.strip():
            raise ValueError("refresh_token cannot be empty")
        return v.strip()


class SessionValidationRequest(BaseModel):
    """Request model for validating session tokens."""
    
    access_token: str = Field(..., description="JWT access token")
    
    @validator('access_token')
    def validate_access_token(cls, v):
        """Validate access token is not empty."""
        if not v or not v.strip():
            raise ValueError("access_token cannot be empty")
        return v.strip()


class LogoutRequest(BaseModel):
    """Request model for user logout."""
    
    session_id: Optional[str] = Field(None, description="Session ID to logout (optional)")
    all_devices: bool = Field(False, description="Whether to logout from all devices")
    
    @validator('session_id')
    def validate_session_id(cls, v):
        """Validate session ID if provided."""
        if v is not None and (not v or not v.strip()):
            raise ValueError("session_id cannot be empty if provided")
        return v.strip() if v else None


class ProfileUpdateRequest(BaseModel):
    """Request model for profile updates."""
    
    updates: Dict[str, Any] = Field(..., description="Fields to update")
    current_password: Optional[str] = Field(None, description="Current password for sensitive field updates")
    
    @validator('updates')
    def validate_updates(cls, v):
        """Validate updates dictionary is not empty."""
        if not v:
            raise ValueError("updates cannot be empty")
        return v
    
    @validator('current_password')
    def validate_current_password(cls, v):
        """Validate current password if provided."""
        if v is not None and not v:
            raise ValueError("current_password cannot be empty if provided")
        return v


class EmailChangeRequest(BaseModel):
    """Request model for email change."""
    
    new_email: EmailStr = Field(..., description="New email address")
    current_password: str = Field(..., description="Current password for verification")
    
    @validator('new_email')
    def validate_new_email(cls, v):
        """Validate new email format."""
        if not v or not v.strip():
            raise ValueError("new_email cannot be empty")
        return v.strip().lower()
    
    @validator('current_password')
    def validate_current_password(cls, v):
        """Validate current password."""
        if not v:
            raise ValueError("current_password cannot be empty")
        return v


class EmailChangeConfirmRequest(BaseModel):
    """Request model for email change confirmation."""
    
    old_email_token: str = Field(..., description="Token sent to old email")
    new_email_token: str = Field(..., description="Token sent to new email")
    
    @validator('old_email_token', 'new_email_token')
    def validate_tokens(cls, v):
        """Validate tokens are not empty."""
        if not v or not v.strip():
            raise ValueError("tokens cannot be empty")
        return v.strip()


class AccountDeletionRequest(BaseModel):
    """Request model for account deletion."""
    
    current_password: str = Field(..., description="Current password for verification")
    confirmation_phrase: str = Field(..., description="Required confirmation phrase")
    
    @validator('current_password')
    def validate_current_password(cls, v):
        """Validate current password."""
        if not v:
            raise ValueError("current_password cannot be empty")
        return v
    
    @validator('confirmation_phrase')
    def validate_confirmation_phrase(cls, v):
        """Validate confirmation phrase."""
        if not v or v != "DELETE MY ACCOUNT":
            raise ValueError("confirmation_phrase must be 'DELETE MY ACCOUNT'")
        return v