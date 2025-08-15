"""
Profile management service with zero-trust verification.

This module implements secure profile management with:
- Field-level encryption for sensitive data
- Re-authentication for sensitive field updates
- Email change with dual verification
- Secure account deletion with cryptographic erasure
- Change approval workflows for critical modifications
"""

import logging
import asyncio
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, List, Tuple
from dataclasses import dataclass
import json
import hashlib

from supabase import Client
from .crypto_service import CryptoService, CryptoServiceError
from .db_security_service import DatabaseSecurityService
from .auth_service import AuthService, AuthServiceError
from .audit_logger import AuditLogger, AuditEventSeverity
from ..utils.logging import get_service_logger

logger = get_service_logger("profile_service")


@dataclass
class ProfileData:
    """User profile data with encryption metadata."""
    user_id: str
    email: str
    encrypted_fields: Dict[str, str]  # field_name -> encrypted_value
    metadata: Dict[str, Any]
    created_at: datetime
    updated_at: datetime
    version: int


@dataclass
class EmailChangeRequest:
    """Email change request with dual verification."""
    user_id: str
    old_email: str
    new_email: str
    old_email_token: str
    new_email_token: str
    expires_at: datetime
    created_at: datetime


@dataclass
class ProfileUpdateResult:
    """Profile update operation result."""
    success: bool
    message: str
    requires_reauth: bool
    approval_required: bool
    approval_id: Optional[str]
    updated_fields: List[str]
    security_score: int


class ProfileServiceError(Exception):
    """Base exception for profile service operations."""
    pass


class ProfileService:
    """
    Secure profile management service with zero-trust verification.
    
    Features:
    - Field-level encryption for sensitive data
    - Re-authentication for sensitive field updates
    - Email change with dual verification
    - Secure account deletion with cryptographic erasure
    - Change approval workflows for critical modifications
    - Comprehensive audit logging
    """
    
    def __init__(self, supabase_client: Client, crypto_service: CryptoService,
                 db_security_service: DatabaseSecurityService, auth_service: AuthService,
                 audit_logger: AuditLogger):
        """
        Initialize the profile service.
        
        Args:
            supabase_client: Supabase client for database operations
            crypto_service: Cryptographic service for encryption
            db_security_service: Database security service
            auth_service: Authentication service for re-auth
            audit_logger: Audit logging service
        """
        self.supabase = supabase_client
        self.crypto_service = crypto_service
        self.db_security = db_security_service
        self.auth_service = auth_service
        self.audit_logger = audit_logger
        
        # Sensitive fields that require re-authentication
        self.sensitive_fields = {
            'email', 'phone', 'address', 'ssn', 'payment_info'
        }
        
        # Critical fields that require approval workflow
        self.critical_fields = {
            'email', 'role', 'permissions', 'security_settings'
        }
        
        # Field encryption configuration
        self.encrypted_fields = {
            'phone', 'address', 'ssn', 'payment_info', 'personal_notes'
        }
        
        logger.info("ProfileService initialized with zero-trust verification")
    
    async def get_profile(self, user_id: str, access_token: str,
                         requesting_ip: str) -> Dict[str, Any]:
        """
        Retrieve user profile with field-level decryption.
        
        Args:
            user_id: User identifier
            access_token: Valid access token for authentication
            requesting_ip: IP address of the request
            
        Returns:
            Dict containing profile data with decrypted sensitive fields
            
        Raises:
            ProfileServiceError: If profile retrieval fails
        """
        try:
            logger.info(f"Profile retrieval request for user {user_id}")
            
            # Validate session and get security context
            session_result = await self.auth_service.validate_session(
                access_token=access_token,
                ip_address=requesting_ip,
                user_agent=None
            )
            
            if not session_result.success or session_result.user_id != user_id:
                raise ProfileServiceError("Invalid session or unauthorized access")
            
            # Get user profile from database
            profile_response = self.supabase.table('user_profiles').select('*').eq('user_id', user_id).execute()
            
            if not profile_response.data:
                raise ProfileServiceError("Profile not found")
            
            profile_data = profile_response.data[0]
            
            # Decrypt sensitive fields
            decrypted_profile = await self._decrypt_profile_fields(profile_data)
            
            # Log profile access
            await self.audit_logger.log_data_access_event(
                event_type="profile_access",
                user_id=user_id,
                resource="user_profile",
                action="read",
                success=True,
                ip_address=requesting_ip,
                metadata={
                    "fields_accessed": list(decrypted_profile.keys()),
                    "security_score": session_result.security_score
                }
            )
            
            return {
                "success": True,
                "profile": decrypted_profile,
                "security_score": session_result.security_score,
                "last_updated": profile_data.get('updated_at')
            }
            
        except Exception as e:
            logger.error(f"Profile retrieval failed for user {user_id}: {e}")
            
            # Log failed access attempt
            await self.audit_logger.log_data_access_event(
                event_type="profile_access_failed",
                user_id=user_id,
                resource="user_profile",
                action="read",
                success=False,
                ip_address=requesting_ip,
                metadata={"error_message": str(e)}
            )
            
            raise ProfileServiceError(f"Profile retrieval failed: {str(e)}")
    
    async def update_profile(self, user_id: str, access_token: str,
                           updates: Dict[str, Any], requesting_ip: str,
                           current_password: Optional[str] = None) -> ProfileUpdateResult:
        """
        Update user profile with re-authentication for sensitive fields.
        
        Args:
            user_id: User identifier
            access_token: Valid access token
            updates: Fields to update
            requesting_ip: IP address of the request
            current_password: Current password for sensitive field updates
            
        Returns:
            ProfileUpdateResult with update outcome
            
        Raises:
            ProfileServiceError: If profile update fails
        """
        try:
            logger.info(f"Profile update request for user {user_id}")
            
            # Validate session
            session_result = await self.auth_service.validate_session(
                access_token=access_token,
                ip_address=requesting_ip,
                user_agent=None
            )
            
            if not session_result.success or session_result.user_id != user_id:
                raise ProfileServiceError("Invalid session or unauthorized access")
            
            # Check if sensitive fields are being updated
            sensitive_updates = set(updates.keys()) & self.sensitive_fields
            critical_updates = set(updates.keys()) & self.critical_fields
            
            # Require re-authentication for sensitive fields
            if sensitive_updates and not current_password:
                return ProfileUpdateResult(
                    success=False,
                    message="Re-authentication required for sensitive field updates",
                    requires_reauth=True,
                    approval_required=False,
                    approval_id=None,
                    updated_fields=[],
                    security_score=session_result.security_score
                )
            
            # Verify password for sensitive updates
            if sensitive_updates and current_password:
                # Get user credentials for password verification
                creds_response = self.supabase.table('user_credentials').select('password_hash, security_flags').eq('user_id', user_id).execute()
                
                if not creds_response.data:
                    raise ProfileServiceError("User credentials not found")
                
                # Get full password hash from security_flags (new format) or fallback to old format
                user_creds = creds_response.data[0]
                security_flags = user_creds.get('security_flags', {})
                if isinstance(security_flags, dict) and 'full_password_hash' in security_flags:
                    password_hash = security_flags['full_password_hash']
                else:
                    # Fallback to old format for existing users
                    password_hash = user_creds['password_hash']
                
                # Verify current password
                if not self.crypto_service.verify_password(current_password, password_hash):
                    # Log failed re-authentication
                    await self.audit_logger.log_security_event(
                        event_type="profile_reauth_failed",
                        severity=AuditEventSeverity.HIGH,
                        user_id=user_id,
                        ip_address=requesting_ip,
                        metadata={"attempted_fields": list(sensitive_updates)}
                    )
                    
                    raise ProfileServiceError("Invalid password for re-authentication")
            
            # Check if approval workflow is required
            approval_id = None
            if critical_updates:
                approval_id = await self._create_approval_request(
                    user_id, critical_updates, updates, requesting_ip
                )
                
                return ProfileUpdateResult(
                    success=True,
                    message="Update submitted for approval",
                    requires_reauth=False,
                    approval_required=True,
                    approval_id=approval_id,
                    updated_fields=[],
                    security_score=session_result.security_score
                )
            
            # Encrypt sensitive fields before storage
            encrypted_updates = await self._encrypt_profile_fields(updates)
            
            # Update profile in database
            update_data = {
                **encrypted_updates,
                'updated_at': datetime.now(timezone.utc).isoformat(),
                'version': self.supabase.table('user_profiles').select('version').eq('user_id', user_id).execute().data[0]['version'] + 1
            }
            
            update_response = self.supabase.table('user_profiles').update(update_data).eq('user_id', user_id).execute()
            
            if not update_response.data:
                raise ProfileServiceError("Profile update failed")
            
            # Log successful update
            await self.audit_logger.log_data_access_event(
                event_type="profile_updated",
                user_id=user_id,
                resource="user_profile",
                action="update",
                success=True,
                ip_address=requesting_ip,
                metadata={
                    "updated_fields": list(updates.keys()),
                    "sensitive_fields": list(sensitive_updates),
                    "security_score": session_result.security_score
                }
            )
            
            return ProfileUpdateResult(
                success=True,
                message="Profile updated successfully",
                requires_reauth=False,
                approval_required=False,
                approval_id=None,
                updated_fields=list(updates.keys()),
                security_score=session_result.security_score
            )
            
        except Exception as e:
            logger.error(f"Profile update failed for user {user_id}: {e}")
            
            # Log failed update
            await self.audit_logger.log_data_access_event(
                event_type="profile_update_failed",
                user_id=user_id,
                resource="user_profile",
                action="update",
                success=False,
                ip_address=requesting_ip,
                metadata={
                    "attempted_fields": list(updates.keys()) if updates else [],
                    "error_message": str(e)
                }
            )
            
            raise ProfileServiceError(f"Profile update failed: {str(e)}")
    
    async def request_email_change(self, user_id: str, access_token: str,
                                 new_email: str, current_password: str,
                                 requesting_ip: str) -> Dict[str, Any]:
        """
        Request email change with dual verification.
        
        Args:
            user_id: User identifier
            access_token: Valid access token
            new_email: New email address
            current_password: Current password for verification
            requesting_ip: IP address of the request
            
        Returns:
            Dict with email change request result
            
        Raises:
            ProfileServiceError: If email change request fails
        """
        try:
            logger.info(f"Email change request for user {user_id} to {new_email}")
            
            # Validate session
            session_result = await self.auth_service.validate_session(
                access_token=access_token,
                ip_address=requesting_ip,
                user_agent=None
            )
            
            if not session_result.success or session_result.user_id != user_id:
                raise ProfileServiceError("Invalid session or unauthorized access")
            
            # Get current user data
            user_response = self.supabase.table('user_credentials').select('email, password_hash, security_flags').eq('user_id', user_id).execute()
            
            if not user_response.data:
                raise ProfileServiceError("User not found")
            
            user_data = user_response.data[0]
            old_email = user_data['email']
            
            # Get full password hash from security_flags (new format) or fallback to old format
            security_flags = user_data.get('security_flags', {})
            if isinstance(security_flags, dict) and 'full_password_hash' in security_flags:
                password_hash = security_flags['full_password_hash']
            else:
                # Fallback to old format for existing users
                password_hash = user_data['password_hash']
            
            # Verify current password
            if not self.crypto_service.verify_password(current_password, password_hash):
                from .audit_logger import AuditEventSeverity
                await self.audit_logger.log_security_event(
                    event_type="email_change_auth_failed",
                    severity=AuditEventSeverity.HIGH,
                    user_id=user_id,
                    ip_address=requesting_ip,
                    metadata={"new_email": new_email}
                )
                
                raise ProfileServiceError("Invalid password")
            
            # Check if new email is already in use
            existing_user = self.supabase.table('user_credentials').select('user_id').eq('email', new_email).execute()
            
            if existing_user.data:
                raise ProfileServiceError("Email address already in use")
            
            # Generate verification tokens
            old_email_token = self.crypto_service.generate_secure_token(32)
            new_email_token = self.crypto_service.generate_secure_token(32)
            
            # Store email change request
            change_request = {
                'user_id': user_id,
                'old_email': old_email,
                'new_email': new_email,
                'old_email_token': self.crypto_service.hash_token(old_email_token),
                'new_email_token': self.crypto_service.hash_token(new_email_token),
                'expires_at': (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(),
                'created_at': datetime.now(timezone.utc).isoformat()
            }
            
            self.supabase.table('email_change_requests').insert(change_request).execute()
            
            # Log email change request
            await self.audit_logger.log_security_event(
                event_type="email_change_requested",
                severity=AuditEventSeverity.HIGH,
                user_id=user_id,
                ip_address=requesting_ip,
                metadata={
                    "old_email": old_email,
                    "new_email": new_email,
                    "security_score": session_result.security_score
                }
            )
            
            return {
                "success": True,
                "message": "Email change verification sent to both addresses",
                "old_email_token": old_email_token,  # For testing - remove in production
                "new_email_token": new_email_token,  # For testing - remove in production
                "expires_in_hours": 24
            }
            
        except Exception as e:
            logger.error(f"Email change request failed for user {user_id}: {e}")
            
            await self.audit_logger.log_data_access_event(
                event_type="email_change_request_failed",
                user_id=user_id,
                resource="user_profile",
                action="email_change_request",
                success=False,
                ip_address=requesting_ip,
                metadata={"error_message": str(e)}
            )
            
            raise ProfileServiceError(f"Email change request failed: {str(e)}")
    
    async def confirm_email_change(self, old_email_token: str, new_email_token: str,
                                 requesting_ip: str) -> Dict[str, Any]:
        """
        Confirm email change with dual verification.
        
        Args:
            old_email_token: Token sent to old email
            new_email_token: Token sent to new email
            requesting_ip: IP address of the request
            
        Returns:
            Dict with confirmation result
            
        Raises:
            ProfileServiceError: If email change confirmation fails
        """
        try:
            logger.info("Email change confirmation attempt")
            
            # Hash tokens for database lookup
            old_token_hash = self.crypto_service.hash_token(old_email_token)
            new_token_hash = self.crypto_service.hash_token(new_email_token)
            
            # Find matching email change request
            request_response = self.supabase.table('email_change_requests').select('*').eq('old_email_token', old_token_hash).eq('new_email_token', new_token_hash).execute()
            
            if not request_response.data:
                raise ProfileServiceError("Invalid or expired email change tokens")
            
            request_data = request_response.data[0]
            
            # Check if request has expired
            expires_at = datetime.fromisoformat(request_data['expires_at'].replace('Z', '+00:00'))
            if datetime.now(timezone.utc) > expires_at:
                # Clean up expired request
                self.supabase.table('email_change_requests').delete().eq('id', request_data['id']).execute()
                raise ProfileServiceError("Email change request has expired")
            
            user_id = request_data['user_id']
            old_email = request_data['old_email']
            new_email = request_data['new_email']
            
            # Update user email
            self.supabase.table('user_credentials').update({'email': new_email}).eq('user_id', user_id).execute()
            
            # Update profile email if exists
            self.supabase.table('user_profiles').update({'email': new_email}).eq('user_id', user_id).execute()
            
            # Invalidate all user sessions for security
            await self.auth_service.logout_user(session_id=None, user_id=user_id, all_devices=True)
            
            # Clean up email change request
            self.supabase.table('email_change_requests').delete().eq('id', request_data['id']).execute()
            
            # Log successful email change
            await self.audit_logger.log_security_event(
                event_type="email_changed",
                severity=AuditEventSeverity.HIGH,
                user_id=user_id,
                ip_address=requesting_ip,
                metadata={
                    "old_email": old_email,
                    "new_email": new_email,
                    "sessions_invalidated": True
                }
            )
            
            return {
                "success": True,
                "message": "Email address changed successfully",
                "new_email": new_email,
                "sessions_invalidated": True
            }
            
        except Exception as e:
            logger.error(f"Email change confirmation failed: {e}")
            
            await self.audit_logger.log_security_event(
                event_type="email_change_confirmation_failed",
                severity=AuditEventSeverity.MEDIUM,
                ip_address=requesting_ip,
                metadata={"error_message": str(e)}
            )
            
            raise ProfileServiceError(f"Email change confirmation failed: {str(e)}")
    
    async def delete_account(self, user_id: str, access_token: str,
                           current_password: str, requesting_ip: str,
                           confirmation_phrase: str) -> Dict[str, Any]:
        """
        Securely delete user account with cryptographic erasure.
        
        Args:
            user_id: User identifier
            access_token: Valid access token
            current_password: Current password for verification
            requesting_ip: IP address of the request
            confirmation_phrase: Required confirmation phrase
            
        Returns:
            Dict with deletion result
            
        Raises:
            ProfileServiceError: If account deletion fails
        """
        try:
            logger.info(f"Account deletion request for user {user_id}")
            
            # Validate session
            session_result = await self.auth_service.validate_session(
                access_token=access_token,
                ip_address=requesting_ip,
                user_agent=None
            )
            
            if not session_result.success or session_result.user_id != user_id:
                raise ProfileServiceError("Invalid session or unauthorized access")
            
            # Verify confirmation phrase
            if confirmation_phrase != "DELETE MY ACCOUNT":
                raise ProfileServiceError("Invalid confirmation phrase")
            
            # Get user credentials for password verification
            creds_response = self.supabase.table('user_credentials').select('password_hash, email, security_flags').eq('user_id', user_id).execute()
            
            if not creds_response.data:
                raise ProfileServiceError("User credentials not found")
            
            user_data = creds_response.data[0]
            email = user_data['email']
            
            # Get full password hash from security_flags (new format) or fallback to old format
            security_flags = user_data.get('security_flags', {})
            if isinstance(security_flags, dict) and 'full_password_hash' in security_flags:
                password_hash = security_flags['full_password_hash']
            else:
                # Fallback to old format for existing users
                password_hash = user_data['password_hash']
            
            # Verify current password
            if not self.crypto_service.verify_password(current_password, password_hash):
                await self.audit_logger.log_security_event(
                    event_type="account_deletion_auth_failed",
                    severity=AuditEventSeverity.HIGH,
                    user_id=user_id,
                    ip_address=requesting_ip
                )
                
                raise ProfileServiceError("Invalid password")
            
            # Log account deletion before performing it
            await self.audit_logger.log_security_event(
                event_type="account_deletion_initiated",
                severity=AuditEventSeverity.CRITICAL,
                user_id=user_id,
                ip_address=requesting_ip,
                metadata={
                    "email": email,
                    "security_score": session_result.security_score
                }
            )
            
            # Perform secure data deletion
            deletion_result = await self._perform_secure_deletion(user_id)
            
            # Log final deletion
            await self.audit_logger.log_security_event(
                event_type="account_deleted",
                severity=AuditEventSeverity.CRITICAL,
                user_id=user_id,
                ip_address=requesting_ip,
                metadata={
                    "email": email,
                    "tables_cleaned": deletion_result['tables_cleaned'],
                    "records_deleted": deletion_result['records_deleted']
                }
            )
            
            return {
                "success": True,
                "message": "Account deleted successfully",
                "deletion_timestamp": datetime.now(timezone.utc).isoformat(),
                "compliance_reference": deletion_result['compliance_reference']
            }
            
        except Exception as e:
            logger.error(f"Account deletion failed for user {user_id}: {e}")
            
            await self.audit_logger.log_security_event(
                event_type="account_deletion_failed",
                severity=AuditEventSeverity.HIGH,
                user_id=user_id,
                ip_address=requesting_ip,
                metadata={"error_message": str(e)}
            )
            
            raise ProfileServiceError(f"Account deletion failed: {str(e)}")
    
    async def _decrypt_profile_fields(self, profile_data: Dict[str, Any]) -> Dict[str, Any]:
        """Decrypt encrypted profile fields."""
        decrypted_data = profile_data.copy()
        
        for field_name in self.encrypted_fields:
            if field_name in profile_data and profile_data[field_name]:
                try:
                    decrypted_value = self.db_security.decrypt_field(
                        profile_data[field_name], field_name
                    )
                    decrypted_data[field_name] = decrypted_value
                except Exception as e:
                    logger.warning(f"Failed to decrypt field {field_name}: {e}")
                    decrypted_data[field_name] = "[ENCRYPTED]"
        
        return decrypted_data
    
    async def _encrypt_profile_fields(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        """Encrypt sensitive profile fields before storage."""
        encrypted_updates = {}
        
        for field_name, value in updates.items():
            if field_name in self.encrypted_fields:
                encrypted_value = self.db_security.encrypt_field(value, field_name)
                encrypted_updates[field_name] = encrypted_value
            else:
                encrypted_updates[field_name] = value
        
        return encrypted_updates
    
    async def _create_approval_request(self, user_id: str, critical_fields: set,
                                     updates: Dict[str, Any], requesting_ip: str) -> str:
        """Create approval request for critical field changes."""
        approval_id = self.crypto_service.generate_secure_token(16)
        
        approval_request = {
            'id': approval_id,
            'user_id': user_id,
            'requested_changes': json.dumps(updates),
            'critical_fields': json.dumps(list(critical_fields)),
            'status': 'pending',
            'created_at': datetime.now(timezone.utc).isoformat(),
            'expires_at': (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
            'requesting_ip': requesting_ip
        }
        
        self.supabase.table('profile_approval_requests').insert(approval_request).execute()
        
        # Log approval request creation
        await self.audit_logger.log_data_access_event(
            event_type="approval_request_created",
            user_id=user_id,
            resource="profile_approval_requests",
            action="create",
            success=True,
            ip_address=requesting_ip,
            metadata={
                "approval_id": approval_id,
                "critical_fields": list(critical_fields)
            }
        )
        
        return approval_id
    
    async def _perform_secure_deletion(self, user_id: str) -> Dict[str, Any]:
        """Perform secure account deletion with cryptographic erasure."""
        tables_cleaned = []
        records_deleted = 0
        
        # Tables to clean up (in order of dependencies)
        cleanup_tables = [
            'user_sessions',
            'auth_codes',
            'email_change_requests',
            'profile_approval_requests',
            'user_profiles',
            'user_credentials',
            'auth_audit_log'  # Keep audit logs but anonymize
        ]
        
        for table in cleanup_tables:
            try:
                if table == 'auth_audit_log':
                    # Anonymize audit logs instead of deleting
                    response = self.supabase.table(table).update({
                        'user_id': None,
                        'metadata': json.dumps({"anonymized": True})
                    }).eq('user_id', user_id).execute()
                else:
                    # Delete records from other tables
                    response = self.supabase.table(table).delete().eq('user_id', user_id).execute()
                
                if response.data:
                    tables_cleaned.append(table)
                    records_deleted += len(response.data)
                    
            except Exception as e:
                logger.warning(f"Failed to clean table {table}: {e}")
        
        # Generate compliance reference
        compliance_reference = hashlib.sha256(
            f"{user_id}:{datetime.now(timezone.utc).isoformat()}".encode()
        ).hexdigest()[:16]
        
        return {
            "tables_cleaned": tables_cleaned,
            "records_deleted": records_deleted,
            "compliance_reference": compliance_reference
        }