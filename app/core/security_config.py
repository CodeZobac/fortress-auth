"""
Dynamic Security Configuration Management System

This module provides hot-reload capabilities for security configurations,
validation, versioning, and audit trail management.
"""

import json
import asyncio
import hashlib
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List, Callable
from pathlib import Path
from dataclasses import dataclass, asdict
from enum import Enum
import logging
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import jsonschema
from jsonschema import validate, ValidationError

logger = logging.getLogger(__name__)


class ConfigChangeType(Enum):
    """Types of configuration changes"""
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"
    ROLLBACK = "rollback"


@dataclass
class ConfigVersion:
    """Configuration version metadata"""
    version: str
    timestamp: datetime
    config_hash: str
    change_type: ConfigChangeType
    changed_by: Optional[str] = None
    description: Optional[str] = None
    rollback_target: Optional[str] = None


@dataclass
class SecurityPolicy:
    """Security policy definition"""
    name: str
    description: str
    rules: Dict[str, Any]
    priority: int
    enabled: bool = True
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class ConfigValidationError(Exception):
    """Configuration validation error"""
    pass


class SecurityConfigManager:
    """
    Dynamic security configuration manager with hot-reload capabilities
    """
    
    def __init__(self, config_dir: str = "config/security"):
        self.config_dir = Path(config_dir)
        self.config_dir.mkdir(parents=True, exist_ok=True)
        
        self._configs: Dict[str, Dict[str, Any]] = {}
        self._versions: Dict[str, List[ConfigVersion]] = {}
        self._observers: List[Observer] = []
        self._change_callbacks: List[Callable] = []
        self._validation_schemas: Dict[str, Dict[str, Any]] = {}
        
        # Initialize default configurations
        self._initialize_default_configs()
        self._load_validation_schemas()
        
    def _initialize_default_configs(self):
        """Initialize default security configurations"""
        default_configs = {
            "password_policy": {
                "min_length": 12,
                "require_uppercase": True,
                "require_lowercase": True,
                "require_numbers": True,
                "require_symbols": True,
                "max_age_days": 90,
                "history_count": 12,
                "breach_check_enabled": True,
                "strength_threshold": 3
            },
            "rate_limiting": {
                "login_attempts": 5,
                "reset_attempts": 3,
                "window_minutes": 15,
                "lockout_minutes": 30,
                "progressive_delay": True,
                "max_delay_seconds": 300,
                "ip_whitelist": [],
                "adaptive_threshold": True
            },
            "session_security": {
                "max_concurrent": 3,
                "access_token_minutes": 15,
                "refresh_token_days": 7,
                "rotation_enabled": True,
                "device_binding": True,
                "ip_validation": True,
                "geolocation_check": True,
                "suspicious_activity_threshold": 70
            },
            "threat_detection": {
                "enable_ml": True,
                "risk_threshold": 70,
                "auto_response": True,
                "intelligence_feeds": ["abuse_ch", "malware_domains"],
                "behavioral_analysis": True,
                "device_fingerprinting": True,
                "anomaly_detection": True,
                "correlation_window_minutes": 60
            },
            "encryption": {
                "algorithm": "AES-256-GCM",
                "key_rotation_days": 30,
                "argon2_memory": 65536,  # 64MB
                "argon2_time": 3,
                "argon2_parallelism": 4,
                "jwt_algorithm": "RS256",
                "jwt_key_size": 2048
            },
            "audit_logging": {
                "enabled": True,
                "retention_days": 365,
                "tamper_proof": True,
                "real_time_alerts": True,
                "log_level": "INFO",
                "sensitive_data_masking": True,
                "correlation_enabled": True,
                "export_formats": ["json", "csv"]
            }
        }
        
        for config_name, config_data in default_configs.items():
            self._save_config_file(config_name, config_data)
            self._configs[config_name] = config_data
            self._create_version(config_name, config_data, ConfigChangeType.CREATE)
    
    def _load_validation_schemas(self):
        """Load JSON schemas for configuration validation"""
        self._validation_schemas = {
            "password_policy": {
                "type": "object",
                "properties": {
                    "min_length": {"type": "integer", "minimum": 8, "maximum": 128},
                    "require_uppercase": {"type": "boolean"},
                    "require_lowercase": {"type": "boolean"},
                    "require_numbers": {"type": "boolean"},
                    "require_symbols": {"type": "boolean"},
                    "max_age_days": {"type": "integer", "minimum": 1, "maximum": 365},
                    "history_count": {"type": "integer", "minimum": 1, "maximum": 50},
                    "breach_check_enabled": {"type": "boolean"},
                    "strength_threshold": {"type": "integer", "minimum": 0, "maximum": 4}
                },
                "required": ["min_length", "require_uppercase", "require_lowercase", 
                           "require_numbers", "require_symbols"],
                "additionalProperties": False
            },
            "rate_limiting": {
                "type": "object",
                "properties": {
                    "login_attempts": {"type": "integer", "minimum": 1, "maximum": 20},
                    "reset_attempts": {"type": "integer", "minimum": 1, "maximum": 10},
                    "window_minutes": {"type": "integer", "minimum": 1, "maximum": 60},
                    "lockout_minutes": {"type": "integer", "minimum": 1, "maximum": 1440},
                    "progressive_delay": {"type": "boolean"},
                    "max_delay_seconds": {"type": "integer", "minimum": 1, "maximum": 3600},
                    "ip_whitelist": {"type": "array", "items": {"type": "string"}},
                    "adaptive_threshold": {"type": "boolean"}
                },
                "required": ["login_attempts", "reset_attempts", "window_minutes", "lockout_minutes"],
                "additionalProperties": False
            },
            "session_security": {
                "type": "object",
                "properties": {
                    "max_concurrent": {"type": "integer", "minimum": 1, "maximum": 10},
                    "access_token_minutes": {"type": "integer", "minimum": 1, "maximum": 60},
                    "refresh_token_days": {"type": "integer", "minimum": 1, "maximum": 30},
                    "rotation_enabled": {"type": "boolean"},
                    "device_binding": {"type": "boolean"},
                    "ip_validation": {"type": "boolean"},
                    "geolocation_check": {"type": "boolean"},
                    "suspicious_activity_threshold": {"type": "integer", "minimum": 0, "maximum": 100}
                },
                "required": ["max_concurrent", "access_token_minutes", "refresh_token_days"],
                "additionalProperties": False
            }
        }
    
    def validate_config(self, config_name: str, config_data: Dict[str, Any]) -> bool:
        """
        Validate configuration against schema
        
        Args:
            config_name: Name of the configuration
            config_data: Configuration data to validate
            
        Returns:
            True if valid
            
        Raises:
            ConfigValidationError: If validation fails
        """
        try:
            if config_name in self._validation_schemas:
                validate(instance=config_data, schema=self._validation_schemas[config_name])
            
            # Additional business logic validation
            if config_name == "password_policy":
                self._validate_password_policy(config_data)
            elif config_name == "rate_limiting":
                self._validate_rate_limiting(config_data)
            elif config_name == "session_security":
                self._validate_session_security(config_data)
                
            return True
            
        except ValidationError as e:
            raise ConfigValidationError(f"Schema validation failed for {config_name}: {e.message}")
        except Exception as e:
            raise ConfigValidationError(f"Validation failed for {config_name}: {str(e)}")
    
    def _validate_password_policy(self, config: Dict[str, Any]):
        """Validate password policy specific rules"""
        if config.get("min_length", 0) < 8:
            raise ConfigValidationError("Password minimum length must be at least 8")
        
        if not any([config.get("require_uppercase"), config.get("require_lowercase"),
                   config.get("require_numbers"), config.get("require_symbols")]):
            raise ConfigValidationError("At least one character requirement must be enabled")
    
    def _validate_rate_limiting(self, config: Dict[str, Any]):
        """Validate rate limiting specific rules"""
        if config.get("login_attempts", 0) > config.get("reset_attempts", 0) * 2:
            logger.warning("Login attempts significantly higher than reset attempts")
    
    def _validate_session_security(self, config: Dict[str, Any]):
        """Validate session security specific rules"""
        if config.get("access_token_minutes", 0) > 60:
            logger.warning("Access token lifetime exceeds recommended 60 minutes")
    
    def get_config(self, config_name: str) -> Optional[Dict[str, Any]]:
        """
        Get configuration by name
        
        Args:
            config_name: Name of the configuration
            
        Returns:
            Configuration data or None if not found
        """
        return self._configs.get(config_name)
    
    def set_config(self, config_name: str, config_data: Dict[str, Any], 
                   changed_by: Optional[str] = None, description: Optional[str] = None) -> bool:
        """
        Set configuration with validation and versioning
        
        Args:
            config_name: Name of the configuration
            config_data: Configuration data
            changed_by: User who made the change
            description: Description of the change
            
        Returns:
            True if successful
            
        Raises:
            ConfigValidationError: If validation fails
        """
        # Validate configuration
        self.validate_config(config_name, config_data)
        
        # Check if this is an update or create
        change_type = ConfigChangeType.UPDATE if config_name in self._configs else ConfigChangeType.CREATE
        
        # Update configuration
        self._configs[config_name] = config_data.copy()
        
        # Save to file
        self._save_config_file(config_name, config_data)
        
        # Create version
        self._create_version(config_name, config_data, change_type, changed_by, description)
        
        # Notify callbacks
        self._notify_change_callbacks(config_name, config_data, change_type)
        
        logger.info(f"Configuration '{config_name}' {change_type.value} successfully")
        return True
    
    def _save_config_file(self, config_name: str, config_data: Dict[str, Any]):
        """Save configuration to file"""
        config_file = self.config_dir / f"{config_name}.json"
        with open(config_file, 'w') as f:
            json.dump(config_data, f, indent=2, default=str)
    
    def _create_version(self, config_name: str, config_data: Dict[str, Any], 
                       change_type: ConfigChangeType, changed_by: Optional[str] = None,
                       description: Optional[str] = None, rollback_target: Optional[str] = None):
        """Create a new version entry"""
        config_hash = hashlib.sha256(json.dumps(config_data, sort_keys=True).encode()).hexdigest()
        
        if config_name not in self._versions:
            self._versions[config_name] = []
        
        version = ConfigVersion(
            version=f"v{len(self._versions[config_name]) + 1}",
            timestamp=datetime.now(timezone.utc),
            config_hash=config_hash,
            change_type=change_type,
            changed_by=changed_by,
            description=description,
            rollback_target=rollback_target
        )
        
        self._versions[config_name].append(version)
        
        # Save version history
        self._save_version_history(config_name)
    
    def _save_version_history(self, config_name: str):
        """Save version history to file"""
        version_file = self.config_dir / f"{config_name}_versions.json"
        versions_data = [asdict(v) for v in self._versions[config_name]]
        
        with open(version_file, 'w') as f:
            json.dump(versions_data, f, indent=2, default=str)
    
    def get_version_history(self, config_name: str) -> List[ConfigVersion]:
        """Get version history for a configuration"""
        return self._versions.get(config_name, [])
    
    def rollback_config(self, config_name: str, target_version: str, 
                       changed_by: Optional[str] = None) -> bool:
        """
        Rollback configuration to a previous version
        
        Args:
            config_name: Name of the configuration
            target_version: Version to rollback to
            changed_by: User performing the rollback
            
        Returns:
            True if successful
        """
        if config_name not in self._versions:
            raise ValueError(f"No version history found for {config_name}")
        
        # Find target version
        target_config = None
        for i, version in enumerate(self._versions[config_name]):
            if version.version == target_version:
                # Load config from that version
                target_config = self._load_config_from_version(config_name, i)
                break
        
        if target_config is None:
            raise ValueError(f"Version {target_version} not found for {config_name}")
        
        # Apply rollback
        self._configs[config_name] = target_config
        self._save_config_file(config_name, target_config)
        
        # Create rollback version entry
        self._create_version(
            config_name, 
            target_config, 
            ConfigChangeType.ROLLBACK,
            changed_by,
            f"Rollback to {target_version}",
            target_version
        )
        
        # Notify callbacks
        self._notify_change_callbacks(config_name, target_config, ConfigChangeType.ROLLBACK)
        
        logger.info(f"Configuration '{config_name}' rolled back to {target_version}")
        return True
    
    def _load_config_from_version(self, config_name: str, version_index: int) -> Dict[str, Any]:
        """Load configuration data from a specific version"""
        # For simplicity, we'll reload from the current file
        # In a production system, you'd store each version separately
        return self._configs.get(config_name, {})
    
    def register_change_callback(self, callback: Callable):
        """Register a callback for configuration changes"""
        self._change_callbacks.append(callback)
    
    def _notify_change_callbacks(self, config_name: str, config_data: Dict[str, Any], 
                                change_type: ConfigChangeType):
        """Notify all registered callbacks of configuration changes"""
        for callback in self._change_callbacks:
            try:
                # Check if callback is async
                if asyncio.iscoroutinefunction(callback):
                    # Schedule the coroutine to run
                    asyncio.create_task(callback(config_name, config_data, change_type))
                else:
                    callback(config_name, config_data, change_type)
            except Exception as e:
                logger.error(f"Error in change callback: {e}")
    
    def start_hot_reload(self):
        """Start file system monitoring for hot-reload"""
        class ConfigFileHandler(FileSystemEventHandler):
            def __init__(self, config_manager):
                self.config_manager = config_manager
            
            def on_modified(self, event):
                if event.is_directory:
                    return
                
                if event.src_path.endswith('.json') and not event.src_path.endswith('_versions.json'):
                    config_name = Path(event.src_path).stem
                    self.config_manager._reload_config_from_file(config_name)
        
        handler = ConfigFileHandler(self)
        observer = Observer()
        observer.schedule(handler, str(self.config_dir), recursive=False)
        observer.start()
        self._observers.append(observer)
        
        logger.info("Hot-reload monitoring started")
    
    def _reload_config_from_file(self, config_name: str):
        """Reload configuration from file"""
        try:
            config_file = self.config_dir / f"{config_name}.json"
            if config_file.exists():
                with open(config_file, 'r') as f:
                    config_data = json.load(f)
                
                # Validate before applying
                self.validate_config(config_name, config_data)
                
                # Check if actually changed
                current_config = self._configs.get(config_name, {})
                if current_config != config_data:
                    self._configs[config_name] = config_data
                    self._create_version(config_name, config_data, ConfigChangeType.UPDATE, 
                                       "file_system", "Hot-reload from file system")
                    self._notify_change_callbacks(config_name, config_data, ConfigChangeType.UPDATE)
                    logger.info(f"Hot-reloaded configuration: {config_name}")
                    
        except Exception as e:
            logger.error(f"Error hot-reloading {config_name}: {e}")
    
    def stop_hot_reload(self):
        """Stop file system monitoring"""
        for observer in self._observers:
            observer.stop()
            observer.join()
        self._observers.clear()
        logger.info("Hot-reload monitoring stopped")
    
    def export_config(self, config_name: Optional[str] = None) -> Dict[str, Any]:
        """Export configuration(s) for backup or migration"""
        if config_name:
            return {config_name: self._configs.get(config_name)}
        return self._configs.copy()
    
    def import_config(self, config_data: Dict[str, Any], changed_by: Optional[str] = None) -> bool:
        """Import configuration(s) from backup or migration"""
        for config_name, data in config_data.items():
            try:
                self.set_config(config_name, data, changed_by, "Imported configuration")
            except Exception as e:
                logger.error(f"Error importing {config_name}: {e}")
                return False
        return True
    
    def get_config_summary(self) -> Dict[str, Any]:
        """Get summary of all configurations"""
        summary = {}
        for config_name, config_data in self._configs.items():
            versions = self._versions.get(config_name, [])
            summary[config_name] = {
                "current_version": versions[-1].version if versions else "v1",
                "last_updated": versions[-1].timestamp if versions else None,
                "total_versions": len(versions),
                "config_size": len(json.dumps(config_data))
            }
        return summary


# Global instance
security_config_manager = SecurityConfigManager()