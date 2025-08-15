"""
Security configuration management service with encrypted storage.

This module provides centralized management of security configurations
with support for dynamic updates, validation, and encrypted storage.
"""

import json
import logging
from typing import Dict, Any, Optional, List
from datetime import datetime, timezone
from app.services.crypto_service import CryptoService, CryptoServiceError
from app.repositories.security_config_repository import SecurityConfigRepository, SecurityConfigRepositoryError

logger = logging.getLogger(__name__)


class SecurityConfigServiceError(Exception):
    """Base exception for security configuration service operations."""
    pass


class SecurityConfigService:
    """
    Service for managing security configurations with encryption and validation.
    
    Features:
    - Encrypted storage of sensitive configuration values
    - Dynamic configuration updates with hot-reload
    - Configuration validation and schema enforcement
    - Audit trail for configuration changes
    - Default security policies with override capabilities
    """
    
    def __init__(self, crypto_service: Optional[CryptoService] = None, 
                 repository: Optional[SecurityConfigRepository] = None):
        """
        Initialize the security configuration service.
        
        Args:
            crypto_service: Optional CryptoService instance for encryption
            repository: Optional SecurityConfigRepository instance
        """
        self._crypto_service = crypto_service or CryptoService()
        self._repository = repository or SecurityConfigRepository()
        self._config_cache = {}
        self._cache_timestamp = None
        self._cache_ttl_seconds = 300  # 5 minutes
        
        # Default security configurations
        self._default_configs = {
            'password_policy': {
                'min_length': 12,
                'require_uppercase': True,
                'require_lowercase': True,
                'require_numbers': True,
                'require_symbols': True,
                'max_age_days': 90,
                'history_count': 5,
                'breach_check_enabled': True,
                'strength_threshold': 3  # zxcvbn score
            },
            'rate_limiting': {
                'login_attempts': 5,
                'reset_attempts': 3,
                'window_minutes': 15,
                'lockout_minutes': 30,
                'progressive_delay': True,
                'ip_blocking_enabled': True,
                'captcha_threshold': 3
            },
            'session_security': {
                'max_concurrent': 3,
                'access_token_minutes': 15,
                'refresh_token_days': 7,
                'rotation_enabled': True,
                'device_binding': True,
                'ip_validation': True,
                'inactivity_timeout_minutes': 60
            },
            'threat_detection': {
                'enable_ml': True,
                'risk_threshold': 70,
                'auto_response': True,
                'behavioral_analysis': True,
                'device_fingerprinting': True,
                'geolocation_tracking': True,
                'anomaly_detection': True
            },
            'encryption_settings': {
                'field_encryption_enabled': True,
                'algorithm': 'AES-256-GCM',
                'key_rotation_days': 90,
                'secure_deletion': True,
                'at_rest_encryption': True
            },
            'audit_settings': {
                'log_all_events': True,
                'retention_days': 365,
                'tamper_proof': True,
                'real_time_monitoring': True,
                'alert_thresholds': {
                    'failed_logins': 10,
                    'suspicious_ips': 5,
                    'high_threat_score': 80
                }
            }
        }
        
        logger.info("SecurityConfigService initialized with encrypted storage")
    
    def _is_cache_valid(self) -> bool:
        """Check if the configuration cache is still valid."""
        if not self._cache_timestamp:
            return False
        
        age_seconds = (datetime.now(timezone.utc) - self._cache_timestamp).total_seconds()
        return age_seconds < self._cache_ttl_seconds
    
    def _encrypt_sensitive_config(self, config_key: str, config_value: Dict[str, Any]) -> Dict[str, Any]:
        """
        Encrypt sensitive configuration values.
        
        Args:
            config_key: Configuration key to determine if encryption is needed
            config_value: Configuration value to potentially encrypt
            
        Returns:
            Configuration value with sensitive fields encrypted
        """
        try:
            # Define which config keys contain sensitive data
            sensitive_keys = {
                'encryption_settings': ['master_key', 'api_keys'],
                'external_services': ['api_keys', 'secrets', 'tokens'],
                'database_config': ['password', 'connection_string']
            }
            
            if config_key not in sensitive_keys:
                return config_value
            
            encrypted_config = config_value.copy()
            
            for sensitive_field in sensitive_keys[config_key]:
                if sensitive_field in encrypted_config:
                    # Encrypt the sensitive field
                    encrypted_value = self._crypto_service.encrypt_sensitive_data(
                        str(encrypted_config[sensitive_field]),
                        additional_data=f"{config_key}:{sensitive_field}"
                    )
                    encrypted_config[sensitive_field] = {
                        'encrypted': True,
                        'value': encrypted_value
                    }
            
            return encrypted_config
            
        except CryptoServiceError as e:
            logger.error(f"Failed to encrypt sensitive config for {config_key}: {e}")
            raise SecurityConfigServiceError(f"Configuration encryption failed: {e}")
    
    def _decrypt_sensitive_config(self, config_key: str, config_value: Dict[str, Any]) -> Dict[str, Any]:
        """
        Decrypt sensitive configuration values.
        
        Args:
            config_key: Configuration key
            config_value: Configuration value with potentially encrypted fields
            
        Returns:
            Configuration value with sensitive fields decrypted
        """
        try:
            decrypted_config = config_value.copy()
            
            # Recursively find and decrypt encrypted fields
            def decrypt_recursive(obj):
                if isinstance(obj, dict):
                    if obj.get('encrypted') is True and 'value' in obj:
                        # Decrypt the value
                        return self._crypto_service.decrypt_sensitive_data(
                            obj['value'],
                            additional_data=f"{config_key}:encrypted_field"
                        )
                    else:
                        # Recursively process nested dictionaries
                        return {k: decrypt_recursive(v) for k, v in obj.items()}
                elif isinstance(obj, list):
                    return [decrypt_recursive(item) for item in obj]
                else:
                    return obj
            
            return decrypt_recursive(decrypted_config)
            
        except CryptoServiceError as e:
            logger.error(f"Failed to decrypt sensitive config for {config_key}: {e}")
            raise SecurityConfigServiceError(f"Configuration decryption failed: {e}")
    
    def _validate_config(self, config_key: str, config_value: Dict[str, Any]) -> bool:
        """
        Validate configuration values against schema.
        
        Args:
            config_key: Configuration key
            config_value: Configuration value to validate
            
        Returns:
            True if configuration is valid
            
        Raises:
            SecurityConfigServiceError: If validation fails
        """
        try:
            # Define validation rules for each configuration type
            validation_rules = {
                'password_policy': {
                    'min_length': (int, lambda x: 8 <= x <= 128),
                    'max_age_days': (int, lambda x: 1 <= x <= 365),
                    'history_count': (int, lambda x: 0 <= x <= 20),
                    'strength_threshold': (int, lambda x: 0 <= x <= 4)
                },
                'rate_limiting': {
                    'login_attempts': (int, lambda x: 1 <= x <= 20),
                    'reset_attempts': (int, lambda x: 1 <= x <= 10),
                    'window_minutes': (int, lambda x: 1 <= x <= 60),
                    'lockout_minutes': (int, lambda x: 1 <= x <= 1440)
                },
                'session_security': {
                    'max_concurrent': (int, lambda x: 1 <= x <= 10),
                    'access_token_minutes': (int, lambda x: 5 <= x <= 60),
                    'refresh_token_days': (int, lambda x: 1 <= x <= 30),
                    'inactivity_timeout_minutes': (int, lambda x: 5 <= x <= 480)
                },
                'threat_detection': {
                    'risk_threshold': (int, lambda x: 0 <= x <= 100)
                },
                'encryption_settings': {
                    'key_rotation_days': (int, lambda x: 1 <= x <= 365)
                },
                'audit_settings': {
                    'retention_days': (int, lambda x: 1 <= x <= 2555)  # ~7 years max
                }
            }
            
            if config_key not in validation_rules:
                logger.warning(f"No validation rules defined for config key: {config_key}")
                return True
            
            rules = validation_rules[config_key]
            
            for field, (expected_type, validator) in rules.items():
                if field in config_value:
                    value = config_value[field]
                    
                    # Check type
                    if not isinstance(value, expected_type):
                        raise SecurityConfigServiceError(
                            f"Invalid type for {config_key}.{field}: expected {expected_type.__name__}"
                        )
                    
                    # Check validation rule
                    if not validator(value):
                        raise SecurityConfigServiceError(
                            f"Invalid value for {config_key}.{field}: {value}"
                        )
            
            logger.debug(f"Configuration validation passed for {config_key}")
            return True
            
        except Exception as e:
            logger.error(f"Configuration validation failed for {config_key}: {e}")
            raise SecurityConfigServiceError(f"Configuration validation failed: {e}")
    
    def get_config(self, config_key: str, use_cache: bool = True) -> Dict[str, Any]:
        """
        Get a security configuration by key.
        
        Args:
            config_key: Configuration key to retrieve
            use_cache: Whether to use cached configuration
            
        Returns:
            Configuration dictionary
            
        Raises:
            SecurityConfigServiceError: If configuration retrieval fails
        """
        try:
            # Check cache first if enabled
            if use_cache and self._is_cache_valid() and config_key in self._config_cache:
                logger.debug(f"Returning cached configuration for {config_key}")
                return self._config_cache[config_key]
            
            # Retrieve from database
            config_data = self._repository.get_config(config_key)
            
            if config_data:
                # Decrypt sensitive fields
                decrypted_config = self._decrypt_sensitive_config(config_key, config_data)
                
                # Update cache
                if use_cache:
                    self._config_cache[config_key] = decrypted_config
                    self._cache_timestamp = datetime.now(timezone.utc)
                
                logger.debug(f"Retrieved configuration for {config_key}")
                return decrypted_config
            
            # Return default configuration if not found
            if config_key in self._default_configs:
                default_config = self._default_configs[config_key].copy()
                logger.info(f"Using default configuration for {config_key}")
                return default_config
            
            raise SecurityConfigServiceError(f"Configuration not found: {config_key}")
            
        except SecurityConfigRepositoryError as e:
            logger.error(f"Repository error retrieving config {config_key}: {e}")
            raise SecurityConfigServiceError(f"Database error: {e}")
        except Exception as e:
            logger.error(f"Unexpected error retrieving config {config_key}: {e}")
            raise SecurityConfigServiceError(f"Configuration retrieval failed: {e}")
    
    def set_config(self, config_key: str, config_value: Dict[str, Any], 
                   updated_by: Optional[str] = None) -> bool:
        """
        Set a security configuration.
        
        Args:
            config_key: Configuration key
            config_value: Configuration value
            updated_by: User ID who updated the configuration
            
        Returns:
            True if configuration was set successfully
            
        Raises:
            SecurityConfigServiceError: If configuration update fails
        """
        try:
            # Validate configuration
            self._validate_config(config_key, config_value)
            
            # Encrypt sensitive fields
            encrypted_config = self._encrypt_sensitive_config(config_key, config_value)
            
            # Store in database
            success = self._repository.set_config(
                config_key, 
                encrypted_config, 
                updated_by=updated_by
            )
            
            if success:
                # Clear cache to force reload
                self._config_cache.pop(config_key, None)
                self._cache_timestamp = None
                
                logger.info(f"Configuration updated for {config_key}")
                return True
            else:
                raise SecurityConfigServiceError("Failed to store configuration")
                
        except SecurityConfigRepositoryError as e:
            logger.error(f"Repository error setting config {config_key}: {e}")
            raise SecurityConfigServiceError(f"Database error: {e}")
        except Exception as e:
            logger.error(f"Unexpected error setting config {config_key}: {e}")
            raise SecurityConfigServiceError(f"Configuration update failed: {e}")
    
    def get_all_configs(self, include_defaults: bool = True) -> Dict[str, Dict[str, Any]]:
        """
        Get all security configurations.
        
        Args:
            include_defaults: Whether to include default configurations
            
        Returns:
            Dictionary of all configurations
            
        Raises:
            SecurityConfigServiceError: If retrieval fails
        """
        try:
            # Get all configurations from database
            all_configs = self._repository.get_all_configs()
            
            # Decrypt sensitive fields
            decrypted_configs = {}
            for config_key, config_value in all_configs.items():
                decrypted_configs[config_key] = self._decrypt_sensitive_config(
                    config_key, config_value
                )
            
            # Add default configurations if requested
            if include_defaults:
                for config_key, default_value in self._default_configs.items():
                    if config_key not in decrypted_configs:
                        decrypted_configs[config_key] = default_value.copy()
            
            logger.info(f"Retrieved {len(decrypted_configs)} security configurations")
            return decrypted_configs
            
        except SecurityConfigRepositoryError as e:
            logger.error(f"Repository error retrieving all configs: {e}")
            raise SecurityConfigServiceError(f"Database error: {e}")
        except Exception as e:
            logger.error(f"Unexpected error retrieving all configs: {e}")
            raise SecurityConfigServiceError(f"Configuration retrieval failed: {e}")
    
    def delete_config(self, config_key: str, updated_by: Optional[str] = None) -> bool:
        """
        Delete a security configuration.
        
        Args:
            config_key: Configuration key to delete
            updated_by: User ID who deleted the configuration
            
        Returns:
            True if configuration was deleted successfully
            
        Raises:
            SecurityConfigServiceError: If deletion fails
        """
        try:
            success = self._repository.delete_config(config_key, updated_by=updated_by)
            
            if success:
                # Clear from cache
                self._config_cache.pop(config_key, None)
                logger.info(f"Configuration deleted: {config_key}")
                return True
            else:
                logger.warning(f"Configuration not found for deletion: {config_key}")
                return False
                
        except SecurityConfigRepositoryError as e:
            logger.error(f"Repository error deleting config {config_key}: {e}")
            raise SecurityConfigServiceError(f"Database error: {e}")
        except Exception as e:
            logger.error(f"Unexpected error deleting config {config_key}: {e}")
            raise SecurityConfigServiceError(f"Configuration deletion failed: {e}")
    
    def reload_cache(self) -> int:
        """
        Reload the configuration cache from database.
        
        Returns:
            Number of configurations loaded into cache
            
        Raises:
            SecurityConfigServiceError: If cache reload fails
        """
        try:
            # Clear existing cache
            self._config_cache.clear()
            self._cache_timestamp = None
            
            # Load all configurations
            all_configs = self.get_all_configs(include_defaults=False)
            
            # Update cache
            self._config_cache = all_configs
            self._cache_timestamp = datetime.now(timezone.utc)
            
            logger.info(f"Configuration cache reloaded with {len(all_configs)} entries")
            return len(all_configs)
            
        except Exception as e:
            logger.error(f"Failed to reload configuration cache: {e}")
            raise SecurityConfigServiceError(f"Cache reload failed: {e}")
    
    def get_config_history(self, config_key: str, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get configuration change history.
        
        Args:
            config_key: Configuration key
            limit: Maximum number of history entries to return
            
        Returns:
            List of configuration history entries
            
        Raises:
            SecurityConfigServiceError: If history retrieval fails
        """
        try:
            history = self._repository.get_config_history(config_key, limit)
            
            logger.debug(f"Retrieved {len(history)} history entries for {config_key}")
            return history
            
        except SecurityConfigRepositoryError as e:
            logger.error(f"Repository error retrieving config history for {config_key}: {e}")
            raise SecurityConfigServiceError(f"Database error: {e}")
        except Exception as e:
            logger.error(f"Unexpected error retrieving config history for {config_key}: {e}")
            raise SecurityConfigServiceError(f"History retrieval failed: {e}")
    
    def validate_all_configs(self) -> Dict[str, bool]:
        """
        Validate all current configurations.
        
        Returns:
            Dictionary mapping config keys to validation results
            
        Raises:
            SecurityConfigServiceError: If validation process fails
        """
        try:
            all_configs = self.get_all_configs(include_defaults=True)
            validation_results = {}
            
            for config_key, config_value in all_configs.items():
                try:
                    self._validate_config(config_key, config_value)
                    validation_results[config_key] = True
                except SecurityConfigServiceError:
                    validation_results[config_key] = False
            
            logger.info(f"Validated {len(validation_results)} configurations")
            return validation_results
            
        except Exception as e:
            logger.error(f"Configuration validation process failed: {e}")
            raise SecurityConfigServiceError(f"Validation process failed: {e}")
    
    def get_service_info(self) -> Dict[str, Any]:
        """
        Get information about the security configuration service.
        
        Returns:
            Dictionary with service information
        """
        return {
            "cache_ttl_seconds": self._cache_ttl_seconds,
            "cached_configs": len(self._config_cache),
            "cache_valid": self._is_cache_valid(),
            "default_configs": list(self._default_configs.keys()),
            "encryption_enabled": True,
            "validation_enabled": True,
            "status": "operational"
        }