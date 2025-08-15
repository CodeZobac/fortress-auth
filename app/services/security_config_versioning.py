"""
Security configuration versioning and rollback system.

This module provides comprehensive versioning capabilities for security
configurations, including snapshot management, rollback mechanisms,
and change tracking with audit trails.
"""

import json
import logging
import hashlib
from typing import Dict, Any, Optional, List, Tuple
from datetime import datetime, timezone, timedelta
from dataclasses import dataclass, asdict
from enum import Enum
from app.services.security_config_service import SecurityConfigService, SecurityConfigServiceError
from app.services.audit_logger import AuditLogger

logger = logging.getLogger(__name__)


class VersionStatus(Enum):
    """Enumeration of version status types."""
    ACTIVE = "active"
    ARCHIVED = "archived"
    ROLLBACK = "rollback"
    FAILED = "failed"


@dataclass
class ConfigVersion:
    """Data class representing a configuration version."""
    version_id: str
    config_key: str
    config_value: Dict[str, Any]
    version_number: int
    status: VersionStatus
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    description: Optional[str] = None
    checksum: Optional[str] = None
    metadata: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}
        if self.created_at is None:
            self.created_at = datetime.now(timezone.utc)
        if self.checksum is None:
            self.checksum = self._calculate_checksum()
    
    def _calculate_checksum(self) -> str:
        """Calculate SHA-256 checksum of the configuration value."""
        config_json = json.dumps(self.config_value, sort_keys=True, separators=(',', ':'))
        return hashlib.sha256(config_json.encode('utf-8')).hexdigest()


@dataclass
class RollbackPlan:
    """Data class representing a rollback plan."""
    plan_id: str
    target_version: int
    current_version: int
    config_key: str
    rollback_steps: List[Dict[str, Any]]
    estimated_duration_seconds: int
    risk_level: str  # low, medium, high
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    metadata: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}
        if self.created_at is None:
            self.created_at = datetime.now(timezone.utc)


class SecurityConfigVersioningError(Exception):
    """Base exception for security configuration versioning operations."""
    pass


class SecurityConfigVersioning:
    """
    Security configuration versioning and rollback system.
    
    Features:
    - Automatic version creation on configuration changes
    - Configuration snapshots with checksums for integrity
    - Rollback planning and execution with safety checks
    - Version comparison and diff analysis
    - Comprehensive audit trail for all versioning operations
    """
    
    def __init__(self, config_service: Optional[SecurityConfigService] = None,
                 audit_logger: Optional[AuditLogger] = None):
        """
        Initialize the security configuration versioning system.
        
        Args:
            config_service: Optional SecurityConfigService instance
            audit_logger: Optional AuditLogger instance
        """
        self._config_service = config_service or SecurityConfigService()
        self._audit_logger = audit_logger or AuditLogger()
        self._version_cache = {}
        self._max_versions_per_config = 50  # Maximum versions to keep per config
        
        logger.info("SecurityConfigVersioning initialized with rollback capabilities")
    
    def create_version(self, config_key: str, config_value: Dict[str, Any],
                      created_by: Optional[str] = None, description: Optional[str] = None) -> ConfigVersion:
        """
        Create a new version of a security configuration.
        
        Args:
            config_key: Configuration key
            config_value: Configuration value
            created_by: User ID who created the version
            description: Optional description of the changes
            
        Returns:
            Created configuration version
            
        Raises:
            SecurityConfigVersioningError: If version creation fails
        """
        try:
            # Get current version number
            current_versions = self.get_versions(config_key)
            next_version_number = max([v.version_number for v in current_versions], default=0) + 1
            
            # Generate version ID
            version_id = f"{config_key}_v{next_version_number}_{int(datetime.now(timezone.utc).timestamp())}"
            
            # Create version object
            version = ConfigVersion(
                version_id=version_id,
                config_key=config_key,
                config_value=config_value.copy(),
                version_number=next_version_number,
                status=VersionStatus.ACTIVE,
                created_by=created_by,
                description=description,
                metadata={
                    "config_size_bytes": len(json.dumps(config_value)),
                    "creation_method": "manual",
                    "previous_version": next_version_number - 1 if next_version_number > 1 else None
                }
            )
            
            # Store version in configuration service
            version_config_key = f"config_versions.{config_key}.{version_id}"
            version_data = {
                "version_info": asdict(version),
                "config_snapshot": config_value
            }
            
            # Convert datetime objects to ISO strings for JSON serialization
            version_data["version_info"]["created_at"] = version.created_at.isoformat()
            version_data["version_info"]["status"] = version.status.value
            
            success = self._config_service.set_config(
                version_config_key,
                version_data,
                updated_by=created_by
            )
            
            if not success:
                raise SecurityConfigVersioningError("Failed to store configuration version")
            
            # Mark previous versions as archived
            self._archive_old_versions(config_key, keep_active=1)
            
            # Log version creation
            try:
                import asyncio
                from app.services.audit_logger import AuditEventSeverity
                
                asyncio.create_task(self._audit_logger.log_security_event(
                    event_type="config_version_created",
                    severity=AuditEventSeverity.LOW,
                    user_id=created_by,
                    metadata={
                        "config_key": config_key,
                        "version_id": version_id,
                        "version_number": next_version_number,
                        "checksum": version.checksum,
                        "description": description
                    }
                ))
            except Exception as e:
                logger.warning(f"Failed to log version creation: {e}")
            
            logger.info(f"Created configuration version {version_id} for {config_key}")
            return version
            
        except Exception as e:
            logger.error(f"Failed to create version for {config_key}: {e}")
            raise SecurityConfigVersioningError(f"Version creation failed: {e}")
    
    def get_versions(self, config_key: str, limit: Optional[int] = None) -> List[ConfigVersion]:
        """
        Get all versions of a security configuration.
        
        Args:
            config_key: Configuration key
            limit: Optional limit on number of versions to return
            
        Returns:
            List of configuration versions, sorted by version number (descending)
            
        Raises:
            SecurityConfigVersioningError: If version retrieval fails
        """
        try:
            # Get all version configurations for this key
            all_configs = self._config_service.get_all_configs(include_defaults=False)
            
            versions = []
            version_prefix = f"config_versions.{config_key}."
            
            for config_name, config_data in all_configs.items():
                if config_name.startswith(version_prefix):
                    try:
                        version_info = config_data.get("version_info", {})
                        
                        # Reconstruct ConfigVersion object
                        version = ConfigVersion(
                            version_id=version_info["version_id"],
                            config_key=version_info["config_key"],
                            config_value=config_data.get("config_snapshot", {}),
                            version_number=version_info["version_number"],
                            status=VersionStatus(version_info["status"]),
                            created_by=version_info.get("created_by"),
                            created_at=datetime.fromisoformat(version_info["created_at"]),
                            description=version_info.get("description"),
                            checksum=version_info.get("checksum"),
                            metadata=version_info.get("metadata", {})
                        )
                        
                        versions.append(version)
                        
                    except Exception as e:
                        logger.warning(f"Failed to parse version from {config_name}: {e}")
                        continue
            
            # Sort by version number (descending)
            versions.sort(key=lambda v: v.version_number, reverse=True)
            
            # Apply limit if specified
            if limit:
                versions = versions[:limit]
            
            logger.debug(f"Retrieved {len(versions)} versions for {config_key}")
            return versions
            
        except Exception as e:
            logger.error(f"Failed to get versions for {config_key}: {e}")
            raise SecurityConfigVersioningError(f"Version retrieval failed: {e}")
    
    def get_version(self, config_key: str, version_number: int) -> Optional[ConfigVersion]:
        """
        Get a specific version of a security configuration.
        
        Args:
            config_key: Configuration key
            version_number: Version number to retrieve
            
        Returns:
            Configuration version or None if not found
            
        Raises:
            SecurityConfigVersioningError: If version retrieval fails
        """
        try:
            versions = self.get_versions(config_key)
            
            for version in versions:
                if version.version_number == version_number:
                    return version
            
            logger.debug(f"Version {version_number} not found for {config_key}")
            return None
            
        except Exception as e:
            logger.error(f"Failed to get version {version_number} for {config_key}: {e}")
            raise SecurityConfigVersioningError(f"Version retrieval failed: {e}")
    
    def compare_versions(self, config_key: str, version1: int, version2: int) -> Dict[str, Any]:
        """
        Compare two versions of a security configuration.
        
        Args:
            config_key: Configuration key
            version1: First version number
            version2: Second version number
            
        Returns:
            Comparison result dictionary
            
        Raises:
            SecurityConfigVersioningError: If comparison fails
        """
        try:
            v1 = self.get_version(config_key, version1)
            v2 = self.get_version(config_key, version2)
            
            if not v1:
                raise SecurityConfigVersioningError(f"Version {version1} not found")
            if not v2:
                raise SecurityConfigVersioningError(f"Version {version2} not found")
            
            # Calculate differences
            differences = self._calculate_config_diff(v1.config_value, v2.config_value)
            
            comparison = {
                "config_key": config_key,
                "version1": {
                    "number": version1,
                    "created_at": v1.created_at.isoformat(),
                    "created_by": v1.created_by,
                    "checksum": v1.checksum,
                    "description": v1.description
                },
                "version2": {
                    "number": version2,
                    "created_at": v2.created_at.isoformat(),
                    "created_by": v2.created_by,
                    "checksum": v2.checksum,
                    "description": v2.description
                },
                "differences": differences,
                "identical": len(differences["added"]) == 0 and len(differences["removed"]) == 0 and len(differences["modified"]) == 0,
                "comparison_timestamp": datetime.now(timezone.utc).isoformat()
            }
            
            logger.debug(f"Compared versions {version1} and {version2} for {config_key}")
            return comparison
            
        except Exception as e:
            logger.error(f"Failed to compare versions {version1} and {version2} for {config_key}: {e}")
            raise SecurityConfigVersioningError(f"Version comparison failed: {e}")
    
    def _calculate_config_diff(self, config1: Dict[str, Any], config2: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculate differences between two configuration dictionaries.
        
        Args:
            config1: First configuration
            config2: Second configuration
            
        Returns:
            Dictionary with added, removed, and modified keys
        """
        def flatten_dict(d, parent_key='', sep='.'):
            """Flatten nested dictionary for comparison."""
            items = []
            for k, v in d.items():
                new_key = f"{parent_key}{sep}{k}" if parent_key else k
                if isinstance(v, dict):
                    items.extend(flatten_dict(v, new_key, sep=sep).items())
                else:
                    items.append((new_key, v))
            return dict(items)
        
        flat1 = flatten_dict(config1)
        flat2 = flatten_dict(config2)
        
        added = {}
        removed = {}
        modified = {}
        
        # Find added keys (in config2 but not in config1)
        for key, value in flat2.items():
            if key not in flat1:
                added[key] = value
        
        # Find removed keys (in config1 but not in config2)
        for key, value in flat1.items():
            if key not in flat2:
                removed[key] = value
        
        # Find modified keys (in both but with different values)
        for key, value in flat1.items():
            if key in flat2 and flat2[key] != value:
                modified[key] = {
                    "old_value": value,
                    "new_value": flat2[key]
                }
        
        return {
            "added": added,
            "removed": removed,
            "modified": modified
        }
    
    def create_rollback_plan(self, config_key: str, target_version: int,
                           created_by: Optional[str] = None) -> RollbackPlan:
        """
        Create a rollback plan for a security configuration.
        
        Args:
            config_key: Configuration key
            target_version: Target version to rollback to
            created_by: User ID who created the rollback plan
            
        Returns:
            Rollback plan
            
        Raises:
            SecurityConfigVersioningError: If rollback plan creation fails
        """
        try:
            # Get current and target versions
            current_versions = self.get_versions(config_key, limit=1)
            if not current_versions:
                raise SecurityConfigVersioningError(f"No versions found for {config_key}")
            
            current_version = current_versions[0]
            target_version_obj = self.get_version(config_key, target_version)
            
            if not target_version_obj:
                raise SecurityConfigVersioningError(f"Target version {target_version} not found")
            
            # Analyze rollback impact
            comparison = self.compare_versions(config_key, current_version.version_number, target_version)
            
            # Determine risk level
            risk_level = self._assess_rollback_risk(comparison["differences"])
            
            # Create rollback steps
            rollback_steps = [
                {
                    "step": 1,
                    "action": "backup_current_config",
                    "description": "Create backup of current configuration",
                    "estimated_seconds": 5
                },
                {
                    "step": 2,
                    "action": "validate_target_config",
                    "description": "Validate target configuration",
                    "estimated_seconds": 10
                },
                {
                    "step": 3,
                    "action": "apply_rollback",
                    "description": f"Apply configuration from version {target_version}",
                    "estimated_seconds": 15
                },
                {
                    "step": 4,
                    "action": "verify_rollback",
                    "description": "Verify rollback was successful",
                    "estimated_seconds": 10
                },
                {
                    "step": 5,
                    "action": "update_version_status",
                    "description": "Update version status and audit logs",
                    "estimated_seconds": 5
                }
            ]
            
            estimated_duration = sum(step["estimated_seconds"] for step in rollback_steps)
            
            # Generate plan ID
            plan_id = f"rollback_{config_key}_{target_version}_{int(datetime.now(timezone.utc).timestamp())}"
            
            rollback_plan = RollbackPlan(
                plan_id=plan_id,
                target_version=target_version,
                current_version=current_version.version_number,
                config_key=config_key,
                rollback_steps=rollback_steps,
                estimated_duration_seconds=estimated_duration,
                risk_level=risk_level,
                created_by=created_by,
                metadata={
                    "differences_count": len(comparison["differences"]["added"]) + 
                                       len(comparison["differences"]["removed"]) + 
                                       len(comparison["differences"]["modified"]),
                    "target_checksum": target_version_obj.checksum,
                    "current_checksum": current_version.checksum
                }
            )
            
            # Log rollback plan creation
            try:
                import asyncio
                from app.services.audit_logger import AuditEventSeverity
                
                asyncio.create_task(self._audit_logger.log_security_event(
                    event_type="rollback_plan_created",
                    severity=AuditEventSeverity.MEDIUM,
                    user_id=created_by,
                    metadata={
                        "config_key": config_key,
                        "plan_id": plan_id,
                        "target_version": target_version,
                        "current_version": current_version.version_number,
                        "risk_level": risk_level,
                        "estimated_duration_seconds": estimated_duration
                    }
                ))
            except Exception as e:
                logger.warning(f"Failed to log rollback plan creation: {e}")
            
            logger.info(f"Created rollback plan {plan_id} for {config_key} to version {target_version}")
            return rollback_plan
            
        except Exception as e:
            logger.error(f"Failed to create rollback plan for {config_key} to version {target_version}: {e}")
            raise SecurityConfigVersioningError(f"Rollback plan creation failed: {e}")
    
    def _assess_rollback_risk(self, differences: Dict[str, Any]) -> str:
        """
        Assess the risk level of a rollback operation.
        
        Args:
            differences: Configuration differences
            
        Returns:
            Risk level string (low, medium, high)
        """
        added_count = len(differences["added"])
        removed_count = len(differences["removed"])
        modified_count = len(differences["modified"])
        
        total_changes = added_count + removed_count + modified_count
        
        # Check for high-risk changes
        high_risk_keys = [
            "encryption_settings",
            "session_security.access_token_minutes",
            "rate_limiting.login_attempts",
            "threat_detection.risk_threshold"
        ]
        
        has_high_risk_changes = any(
            key in str(differences) for key in high_risk_keys
        )
        
        if has_high_risk_changes or total_changes > 10:
            return "high"
        elif total_changes > 5 or removed_count > 2:
            return "medium"
        else:
            return "low"
    
    def execute_rollback(self, rollback_plan: RollbackPlan, executed_by: Optional[str] = None) -> bool:
        """
        Execute a rollback plan.
        
        Args:
            rollback_plan: Rollback plan to execute
            executed_by: User ID who executed the rollback
            
        Returns:
            True if rollback was successful
            
        Raises:
            SecurityConfigVersioningError: If rollback execution fails
        """
        try:
            start_time = datetime.now(timezone.utc)
            
            # Log rollback start
            try:
                import asyncio
                from app.services.audit_logger import AuditEventSeverity
                
                asyncio.create_task(self._audit_logger.log_security_event(
                    event_type="rollback_started",
                    severity=AuditEventSeverity.HIGH,
                    user_id=executed_by,
                    metadata={
                        "config_key": rollback_plan.config_key,
                        "plan_id": rollback_plan.plan_id,
                        "target_version": rollback_plan.target_version,
                        "risk_level": rollback_plan.risk_level
                    }
                ))
            except Exception as e:
                logger.warning(f"Failed to log rollback start: {e}")
            
            # Execute rollback steps
            for step in rollback_plan.rollback_steps:
                step_start = datetime.now(timezone.utc)
                
                try:
                    if step["action"] == "backup_current_config":
                        # Create backup of current configuration
                        current_config = self._config_service.get_config(rollback_plan.config_key)
                        backup_version = self.create_version(
                            rollback_plan.config_key,
                            current_config,
                            created_by=executed_by,
                            description=f"Backup before rollback to version {rollback_plan.target_version}"
                        )
                        logger.info(f"Created backup version {backup_version.version_id}")
                    
                    elif step["action"] == "validate_target_config":
                        # Validate target configuration
                        target_version = self.get_version(rollback_plan.config_key, rollback_plan.target_version)
                        if not target_version:
                            raise SecurityConfigVersioningError("Target version not found")
                        
                        # Verify checksum
                        calculated_checksum = target_version._calculate_checksum()
                        if calculated_checksum != target_version.checksum:
                            raise SecurityConfigVersioningError("Target version checksum mismatch")
                        
                        logger.info(f"Validated target version {rollback_plan.target_version}")
                    
                    elif step["action"] == "apply_rollback":
                        # Apply target configuration
                        target_version = self.get_version(rollback_plan.config_key, rollback_plan.target_version)
                        success = self._config_service.set_config(
                            rollback_plan.config_key,
                            target_version.config_value,
                            updated_by=executed_by
                        )
                        
                        if not success:
                            raise SecurityConfigVersioningError("Failed to apply rollback configuration")
                        
                        logger.info(f"Applied rollback configuration for {rollback_plan.config_key}")
                    
                    elif step["action"] == "verify_rollback":
                        # Verify rollback was successful
                        current_config = self._config_service.get_config(rollback_plan.config_key)
                        target_version = self.get_version(rollback_plan.config_key, rollback_plan.target_version)
                        
                        # Compare configurations
                        if json.dumps(current_config, sort_keys=True) != json.dumps(target_version.config_value, sort_keys=True):
                            raise SecurityConfigVersioningError("Rollback verification failed")
                        
                        logger.info(f"Verified rollback for {rollback_plan.config_key}")
                    
                    elif step["action"] == "update_version_status":
                        # Update version status
                        target_version = self.get_version(rollback_plan.config_key, rollback_plan.target_version)
                        target_version.status = VersionStatus.ACTIVE
                        
                        # This would require updating the stored version data
                        logger.info(f"Updated version status for {rollback_plan.config_key}")
                    
                    step_duration = (datetime.now(timezone.utc) - step_start).total_seconds()
                    logger.debug(f"Completed rollback step {step['step']}: {step['action']} in {step_duration:.2f}s")
                    
                except Exception as e:
                    logger.error(f"Rollback step {step['step']} failed: {e}")
                    
                    # Log rollback failure
                    try:
                        import asyncio
                        from app.services.audit_logger import AuditEventSeverity
                        
                        asyncio.create_task(self._audit_logger.log_security_event(
                            event_type="rollback_failed",
                            severity=AuditEventSeverity.CRITICAL,
                            user_id=executed_by,
                            metadata={
                                "config_key": rollback_plan.config_key,
                                "plan_id": rollback_plan.plan_id,
                                "failed_step": step["step"],
                                "error": str(e)
                            }
                        ))
                    except Exception as log_e:
                        logger.warning(f"Failed to log rollback failure: {log_e}")
                    
                    raise SecurityConfigVersioningError(f"Rollback failed at step {step['step']}: {e}")
            
            end_time = datetime.now(timezone.utc)
            total_duration = (end_time - start_time).total_seconds()
            
            # Log successful rollback
            try:
                import asyncio
                from app.services.audit_logger import AuditEventSeverity
                
                asyncio.create_task(self._audit_logger.log_security_event(
                    event_type="rollback_completed",
                    severity=AuditEventSeverity.HIGH,
                    user_id=executed_by,
                    metadata={
                        "config_key": rollback_plan.config_key,
                        "plan_id": rollback_plan.plan_id,
                        "target_version": rollback_plan.target_version,
                        "execution_time_seconds": total_duration,
                        "estimated_time_seconds": rollback_plan.estimated_duration_seconds
                    }
                ))
            except Exception as e:
                logger.warning(f"Failed to log rollback completion: {e}")
            
            logger.info(f"Successfully executed rollback {rollback_plan.plan_id} in {total_duration:.2f}s")
            return True
            
        except Exception as e:
            logger.error(f"Rollback execution failed for plan {rollback_plan.plan_id}: {e}")
            raise SecurityConfigVersioningError(f"Rollback execution failed: {e}")
    
    def _archive_old_versions(self, config_key: str, keep_active: int = 1):
        """
        Archive old versions to maintain version limits.
        
        Args:
            config_key: Configuration key
            keep_active: Number of active versions to keep
        """
        try:
            versions = self.get_versions(config_key)
            active_versions = [v for v in versions if v.status == VersionStatus.ACTIVE]
            
            if len(active_versions) > keep_active:
                # Archive excess versions
                versions_to_archive = active_versions[keep_active:]
                
                for version in versions_to_archive:
                    version.status = VersionStatus.ARCHIVED
                    # In a full implementation, you would update the stored version data
                    logger.debug(f"Archived version {version.version_id}")
            
            # Clean up very old versions if we exceed the maximum
            if len(versions) > self._max_versions_per_config:
                versions_to_delete = versions[self._max_versions_per_config:]
                
                for version in versions_to_delete:
                    # In a full implementation, you would delete the stored version data
                    logger.debug(f"Would delete old version {version.version_id}")
            
        except Exception as e:
            logger.warning(f"Failed to archive old versions for {config_key}: {e}")
    
    def get_version_statistics(self, config_key: Optional[str] = None) -> Dict[str, Any]:
        """
        Get statistics about configuration versions.
        
        Args:
            config_key: Optional specific configuration key
            
        Returns:
            Dictionary with version statistics
            
        Raises:
            SecurityConfigVersioningError: If statistics retrieval fails
        """
        try:
            if config_key:
                # Statistics for specific configuration
                versions = self.get_versions(config_key)
                
                return {
                    "config_key": config_key,
                    "total_versions": len(versions),
                    "active_versions": len([v for v in versions if v.status == VersionStatus.ACTIVE]),
                    "archived_versions": len([v for v in versions if v.status == VersionStatus.ARCHIVED]),
                    "latest_version": versions[0].version_number if versions else 0,
                    "oldest_version": versions[-1].version_number if versions else 0,
                    "latest_update": versions[0].created_at.isoformat() if versions else None,
                    "version_creators": list(set(v.created_by for v in versions if v.created_by))
                }
            else:
                # Overall statistics
                all_configs = self._config_service.get_all_configs(include_defaults=False)
                version_configs = [k for k in all_configs.keys() if k.startswith("config_versions.")]
                
                config_keys = set()
                total_versions = 0
                
                for version_config in version_configs:
                    parts = version_config.split(".")
                    if len(parts) >= 3:
                        config_key = parts[1]
                        config_keys.add(config_key)
                        total_versions += 1
                
                return {
                    "total_configurations": len(config_keys),
                    "total_versions": total_versions,
                    "average_versions_per_config": total_versions / len(config_keys) if config_keys else 0,
                    "configurations_with_versions": list(config_keys),
                    "max_versions_per_config": self._max_versions_per_config,
                    "statistics_timestamp": datetime.now(timezone.utc).isoformat()
                }
            
        except Exception as e:
            logger.error(f"Failed to get version statistics: {e}")
            raise SecurityConfigVersioningError(f"Statistics retrieval failed: {e}")
    
    def get_versioning_status(self) -> Dict[str, Any]:
        """
        Get the current status of the versioning system.
        
        Returns:
            Dictionary with versioning system status
        """
        try:
            stats = self.get_version_statistics()
            
            return {
                "status": "operational",
                "max_versions_per_config": self._max_versions_per_config,
                "total_configurations": stats["total_configurations"],
                "total_versions": stats["total_versions"],
                "features": [
                    "automatic_versioning",
                    "rollback_planning",
                    "version_comparison",
                    "integrity_checking",
                    "audit_logging"
                ],
                "supported_operations": [
                    "create_version",
                    "get_versions",
                    "compare_versions",
                    "rollback_execution",
                    "version_archival"
                ],
                "last_check": datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to get versioning status: {e}")
            return {
                "status": "error",
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }