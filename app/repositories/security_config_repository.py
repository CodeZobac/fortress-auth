"""
Repository for security configuration management with database operations.

This module provides data access layer for security configurations
with support for CRUD operations, history tracking, and audit logging.
"""

import logging
from typing import Dict, Any, Optional, List
from datetime import datetime, timezone
from supabase import Client, create_client
from app.config import settings

logger = logging.getLogger(__name__)


class SecurityConfigRepositoryError(Exception):
    """Base exception for security configuration repository operations."""
    pass


class SecurityConfigRepository:
    """
    Repository for managing security configurations in the database.
    
    Features:
    - CRUD operations for security configurations
    - Configuration history tracking
    - Audit logging for configuration changes
    - Transactional operations for data consistency
    """
    
    def __init__(self, supabase_client: Optional[Client] = None):
        """
        Initialize the security configuration repository.
        
        Args:
            supabase_client: Optional Supabase client instance
        """
        self._client = supabase_client or create_client(
            settings.supabase_url,
            settings.supabase_service_role_key
        )
        logger.info("SecurityConfigRepository initialized")
    
    def get_config(self, config_key: str) -> Optional[Dict[str, Any]]:
        """
        Get a security configuration by key.
        
        Args:
            config_key: Configuration key to retrieve
            
        Returns:
            Configuration dictionary or None if not found
            
        Raises:
            SecurityConfigRepositoryError: If database operation fails
        """
        try:
            logger.debug(f"Retrieving security configuration: {config_key}")
            
            response = self._client.table('auth_security_config').select(
                'config_value, description, is_active, updated_at'
            ).eq('config_key', config_key).eq('is_active', True).execute()
            
            if response.data and len(response.data) > 0:
                config_data = response.data[0]
                logger.debug(f"Found security configuration: {config_key}")
                return config_data['config_value']
            
            logger.debug(f"Security configuration not found: {config_key}")
            return None
            
        except Exception as e:
            logger.error(f"Failed to retrieve security configuration {config_key}: {e}")
            raise SecurityConfigRepositoryError(f"Database error: {e}")
    
    def set_config(self, config_key: str, config_value: Dict[str, Any], 
                   description: Optional[str] = None, updated_by: Optional[str] = None) -> bool:
        """
        Set a security configuration.
        
        Args:
            config_key: Configuration key
            config_value: Configuration value
            description: Optional description of the configuration
            updated_by: User ID who updated the configuration
            
        Returns:
            True if configuration was set successfully
            
        Raises:
            SecurityConfigRepositoryError: If database operation fails
        """
        try:
            logger.debug(f"Setting security configuration: {config_key}")
            
            current_time = datetime.now(timezone.utc)
            
            # Check if configuration already exists
            existing_config = self.get_config(config_key)
            
            if existing_config:
                # Update existing configuration
                response = self._client.table('auth_security_config').update({
                    'config_value': config_value,
                    'description': description,
                    'updated_at': current_time.isoformat(),
                    'updated_by': updated_by
                }).eq('config_key', config_key).execute()
                
                logger.info(f"Updated security configuration: {config_key}")
            else:
                # Insert new configuration
                response = self._client.table('auth_security_config').insert({
                    'config_key': config_key,
                    'config_value': config_value,
                    'description': description,
                    'is_active': True,
                    'created_at': current_time.isoformat(),
                    'updated_at': current_time.isoformat(),
                    'updated_by': updated_by
                }).execute()
                
                logger.info(f"Created security configuration: {config_key}")
            
            # Log the configuration change
            self._log_config_change(
                config_key=config_key,
                action='update' if existing_config else 'create',
                updated_by=updated_by,
                success=True
            )
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to set security configuration {config_key}: {e}")
            
            # Log the failed configuration change
            self._log_config_change(
                config_key=config_key,
                action='update' if existing_config else 'create',
                updated_by=updated_by,
                success=False,
                error_message=str(e)
            )
            
            raise SecurityConfigRepositoryError(f"Database error: {e}")
    
    def get_all_configs(self, include_inactive: bool = False) -> Dict[str, Dict[str, Any]]:
        """
        Get all security configurations.
        
        Args:
            include_inactive: Whether to include inactive configurations
            
        Returns:
            Dictionary mapping config keys to config values
            
        Raises:
            SecurityConfigRepositoryError: If database operation fails
        """
        try:
            logger.debug("Retrieving all security configurations")
            
            query = self._client.table('auth_security_config').select(
                'config_key, config_value, description, is_active, updated_at'
            )
            
            if not include_inactive:
                query = query.eq('is_active', True)
            
            response = query.execute()
            
            configs = {}
            for config_data in response.data:
                configs[config_data['config_key']] = config_data['config_value']
            
            logger.debug(f"Retrieved {len(configs)} security configurations")
            return configs
            
        except Exception as e:
            logger.error(f"Failed to retrieve all security configurations: {e}")
            raise SecurityConfigRepositoryError(f"Database error: {e}")
    
    def delete_config(self, config_key: str, updated_by: Optional[str] = None) -> bool:
        """
        Delete a security configuration (mark as inactive).
        
        Args:
            config_key: Configuration key to delete
            updated_by: User ID who deleted the configuration
            
        Returns:
            True if configuration was deleted successfully
            
        Raises:
            SecurityConfigRepositoryError: If database operation fails
        """
        try:
            logger.debug(f"Deleting security configuration: {config_key}")
            
            current_time = datetime.now(timezone.utc)
            
            # Mark configuration as inactive instead of hard delete
            response = self._client.table('auth_security_config').update({
                'is_active': False,
                'updated_at': current_time.isoformat(),
                'updated_by': updated_by
            }).eq('config_key', config_key).eq('is_active', True).execute()
            
            if response.data and len(response.data) > 0:
                logger.info(f"Deleted security configuration: {config_key}")
                
                # Log the configuration change
                self._log_config_change(
                    config_key=config_key,
                    action='delete',
                    updated_by=updated_by,
                    success=True
                )
                
                return True
            else:
                logger.warning(f"Security configuration not found for deletion: {config_key}")
                return False
                
        except Exception as e:
            logger.error(f"Failed to delete security configuration {config_key}: {e}")
            
            # Log the failed configuration change
            self._log_config_change(
                config_key=config_key,
                action='delete',
                updated_by=updated_by,
                success=False,
                error_message=str(e)
            )
            
            raise SecurityConfigRepositoryError(f"Database error: {e}")
    
    def get_config_history(self, config_key: str, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get configuration change history from audit logs.
        
        Args:
            config_key: Configuration key
            limit: Maximum number of history entries to return
            
        Returns:
            List of configuration history entries
            
        Raises:
            SecurityConfigRepositoryError: If database operation fails
        """
        try:
            logger.debug(f"Retrieving configuration history for: {config_key}")
            
            response = self._client.table('auth_audit_log').select(
                'created_at, success, metadata, user_id'
            ).eq('event_type', 'config_change').contains(
                'metadata', {'config_key': config_key}
            ).order('created_at', desc=True).limit(limit).execute()
            
            history = []
            for entry in response.data:
                history.append({
                    'timestamp': entry['created_at'],
                    'success': entry['success'],
                    'action': entry['metadata'].get('action'),
                    'updated_by': entry['user_id'],
                    'error_message': entry['metadata'].get('error_message')
                })
            
            logger.debug(f"Retrieved {len(history)} history entries for {config_key}")
            return history
            
        except Exception as e:
            logger.error(f"Failed to retrieve configuration history for {config_key}: {e}")
            raise SecurityConfigRepositoryError(f"Database error: {e}")
    
    def _log_config_change(self, config_key: str, action: str, updated_by: Optional[str] = None,
                          success: bool = True, error_message: Optional[str] = None):
        """
        Log configuration changes to audit log.
        
        Args:
            config_key: Configuration key that was changed
            action: Action performed (create, update, delete)
            updated_by: User ID who made the change
            success: Whether the operation was successful
            error_message: Error message if operation failed
        """
        try:
            audit_entry = {
                'user_id': updated_by,
                'event_type': 'config_change',
                'event_category': 'admin',
                'severity': 'medium',
                'success': success,
                'metadata': {
                    'config_key': config_key,
                    'action': action
                }
            }
            
            if error_message:
                audit_entry['error_message'] = error_message
                audit_entry['metadata']['error_message'] = error_message
            
            self._client.table('auth_audit_log').insert(audit_entry).execute()
            
        except Exception as e:
            # Don't raise exception for audit logging failures
            logger.error(f"Failed to log configuration change: {e}")
    
    def cleanup_inactive_configs(self, days_old: int = 30) -> int:
        """
        Clean up old inactive configurations.
        
        Args:
            days_old: Number of days old configurations to clean up
            
        Returns:
            Number of configurations cleaned up
            
        Raises:
            SecurityConfigRepositoryError: If cleanup operation fails
        """
        try:
            logger.debug(f"Cleaning up inactive configurations older than {days_old} days")
            
            cutoff_date = datetime.now(timezone.utc) - timedelta(days=days_old)
            
            response = self._client.table('auth_security_config').delete().eq(
                'is_active', False
            ).lt('updated_at', cutoff_date.isoformat()).execute()
            
            deleted_count = len(response.data) if response.data else 0
            
            logger.info(f"Cleaned up {deleted_count} inactive configurations")
            
            # Log cleanup operation
            self._log_config_change(
                config_key='cleanup_operation',
                action='cleanup',
                success=True
            )
            
            return deleted_count
            
        except Exception as e:
            logger.error(f"Failed to cleanup inactive configurations: {e}")
            raise SecurityConfigRepositoryError(f"Database error: {e}")
    
    def get_config_metadata(self, config_key: str) -> Optional[Dict[str, Any]]:
        """
        Get metadata for a security configuration.
        
        Args:
            config_key: Configuration key
            
        Returns:
            Configuration metadata or None if not found
            
        Raises:
            SecurityConfigRepositoryError: If database operation fails
        """
        try:
            logger.debug(f"Retrieving configuration metadata: {config_key}")
            
            response = self._client.table('auth_security_config').select(
                'description, is_active, created_at, updated_at, updated_by'
            ).eq('config_key', config_key).execute()
            
            if response.data and len(response.data) > 0:
                metadata = response.data[0]
                logger.debug(f"Found configuration metadata: {config_key}")
                return metadata
            
            logger.debug(f"Configuration metadata not found: {config_key}")
            return None
            
        except Exception as e:
            logger.error(f"Failed to retrieve configuration metadata {config_key}: {e}")
            raise SecurityConfigRepositoryError(f"Database error: {e}")
    
    def health_check(self) -> Dict[str, Any]:
        """
        Perform health check on the repository.
        
        Returns:
            Dictionary with health check results
        """
        try:
            # Test database connectivity
            response = self._client.table('auth_security_config').select(
                'count'
            ).execute()
            
            config_count = len(response.data) if response.data else 0
            
            return {
                "status": "healthy",
                "database_connected": True,
                "config_count": config_count,
                "last_check": datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Repository health check failed: {e}")
            return {
                "status": "unhealthy",
                "database_connected": False,
                "error": str(e),
                "last_check": datetime.now(timezone.utc).isoformat()
            }