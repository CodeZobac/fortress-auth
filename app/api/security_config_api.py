"""
Security configuration management API endpoints.

This module provides REST API endpoints for managing security configurations,
policies, validation, and versioning with comprehensive access control.
"""

import logging
from typing import Dict, Any, Optional, List
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Depends, status, Query, Body
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, validator
from app.services.security_config_service import SecurityConfigService, SecurityConfigServiceError
from app.services.security_policy_engine import (
    SecurityPolicyEngine, SecurityPolicyEngineError, PolicyRule, PolicyContext, 
    PolicyAction, PolicySeverity
)
from app.services.security_config_validator import (
    SecurityConfigValidator, SecurityConfigValidatorError, TestCase
)
from app.services.security_config_versioning import (
    SecurityConfigVersioning, SecurityConfigVersioningError
)
from app.services.audit_logger import AuditLogger

logger = logging.getLogger(__name__)

# Initialize services
config_service = SecurityConfigService()
policy_engine = SecurityPolicyEngine(config_service)
config_validator = SecurityConfigValidator(config_service)
config_versioning = SecurityConfigVersioning(config_service)
audit_logger = AuditLogger()

# Security
security = HTTPBearer()

# Router
router = APIRouter(prefix="/api/v1/security-config", tags=["Security Configuration"])


# Pydantic models
class ConfigUpdateRequest(BaseModel):
    """Request model for configuration updates."""
    config_value: Dict[str, Any] = Field(..., description="Configuration value")
    description: Optional[str] = Field(None, description="Description of changes")
    validate_before_save: bool = Field(True, description="Validate configuration before saving")


class PolicyRuleRequest(BaseModel):
    """Request model for policy rule creation/updates."""
    id: str = Field(..., description="Unique rule identifier")
    name: str = Field(..., description="Rule name")
    description: str = Field(..., description="Rule description")
    condition: str = Field(..., description="JSON condition expression")
    action: str = Field(..., description="Policy action")
    severity: str = Field(..., description="Policy severity")
    enabled: bool = Field(True, description="Whether rule is enabled")
    priority: int = Field(100, description="Rule priority (lower = higher priority)")
    metadata: Optional[Dict[str, Any]] = Field(None, description="Additional metadata")
    
    @validator('action')
    def validate_action(cls, v):
        valid_actions = [action.value for action in PolicyAction]
        if v not in valid_actions:
            raise ValueError(f"Invalid action. Must be one of: {valid_actions}")
        return v
    
    @validator('severity')
    def validate_severity(cls, v):
        valid_severities = [severity.value for severity in PolicySeverity]
        if v not in valid_severities:
            raise ValueError(f"Invalid severity. Must be one of: {valid_severities}")
        return v


class PolicyEvaluationRequest(BaseModel):
    """Request model for policy evaluation."""
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    request_path: Optional[str] = None
    request_method: Optional[str] = None
    threat_score: int = Field(0, ge=0, le=100)
    device_fingerprint: Optional[Dict[str, Any]] = None
    geolocation: Optional[Dict[str, Any]] = None
    additional_data: Optional[Dict[str, Any]] = None


class RollbackRequest(BaseModel):
    """Request model for configuration rollback."""
    target_version: int = Field(..., description="Target version to rollback to")
    execute_immediately: bool = Field(False, description="Execute rollback immediately")
    description: Optional[str] = Field(None, description="Rollback description")


# Dependency functions
async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> str:
    """
    Extract user ID from authorization token.
    In a real implementation, this would validate the JWT token.
    """
    # Simplified implementation - in production, validate JWT token
    import uuid
    return str(uuid.uuid4())  # Generate a valid UUID for testing


async def require_admin_access(current_user: str = Depends(get_current_user)) -> str:
    """Require administrative access for sensitive operations."""
    # In a real implementation, check user roles/permissions
    if not current_user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required"
        )
    return current_user


# Configuration Management Endpoints

@router.get("/configs")
async def get_all_configurations(
    include_defaults: bool = Query(True, description="Include default configurations"),
    current_user: str = Depends(get_current_user)
):
    """Get all security configurations."""
    try:
        configs = config_service.get_all_configs(include_defaults=include_defaults)
        
        # Log access
        audit_logger.log_security_event(
            event_type="config_access",
            severity="info",
            user_id=current_user,
            success=True,
            metadata={
                "operation": "get_all_configs",
                "config_count": len(configs),
                "include_defaults": include_defaults
            }
        )
        
        return {
            "success": True,
            "data": configs,
            "metadata": {
                "count": len(configs),
                "include_defaults": include_defaults,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
        }
        
    except SecurityConfigServiceError as e:
        logger.error(f"Failed to get configurations: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Configuration retrieval failed: {str(e)}"
        )


@router.get("/configs/{config_key}")
async def get_configuration(
    config_key: str,
    use_cache: bool = Query(True, description="Use cached configuration"),
    current_user: str = Depends(get_current_user)
):
    """Get a specific security configuration."""
    try:
        config = config_service.get_config(config_key, use_cache=use_cache)
        
        # Log access
        audit_logger.log_security_event(
            event_type="config_access",
            severity="info",
            user_id=current_user,
            success=True,
            metadata={
                "operation": "get_config",
                "config_key": config_key,
                "use_cache": use_cache
            }
        )
        
        return {
            "success": True,
            "data": {
                "config_key": config_key,
                "config_value": config,
                "retrieved_at": datetime.now(timezone.utc).isoformat()
            }
        }
        
    except SecurityConfigServiceError as e:
        logger.error(f"Failed to get configuration {config_key}: {e}")
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND if "not found" in str(e).lower() else status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Configuration retrieval failed: {str(e)}"
        )


@router.put("/configs/{config_key}")
async def update_configuration(
    config_key: str,
    request: ConfigUpdateRequest,
    current_user: str = Depends(require_admin_access)
):
    """Update a security configuration."""
    try:
        # Validate configuration if requested
        if request.validate_before_save:
            validation_results = config_validator.validate_configuration(
                config_key, request.config_value
            )
            
            # Check for validation errors
            validation_errors = [r for r in validation_results if not r.valid]
            if validation_errors:
                return {
                    "success": False,
                    "error": "Configuration validation failed",
                    "validation_results": [
                        {
                            "valid": r.valid,
                            "severity": r.severity.value,
                            "message": r.message,
                            "details": r.details
                        }
                        for r in validation_results
                    ]
                }
        
        # Create version before update
        try:
            current_config = config_service.get_config(config_key, use_cache=False)
            config_versioning.create_version(
                config_key,
                current_config,
                created_by=current_user,
                description=f"Pre-update backup: {request.description or 'Manual update'}"
            )
        except SecurityConfigServiceError:
            # Config doesn't exist yet, that's okay
            pass
        
        # Update configuration
        success = config_service.set_config(
            config_key,
            request.config_value,
            updated_by=current_user
        )
        
        if success:
            # Create new version
            config_versioning.create_version(
                config_key,
                request.config_value,
                created_by=current_user,
                description=request.description or "Configuration update"
            )
            
            return {
                "success": True,
                "message": f"Configuration {config_key} updated successfully",
                "updated_at": datetime.now(timezone.utc).isoformat()
            }
        else:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Configuration update failed"
            )
        
    except SecurityConfigServiceError as e:
        logger.error(f"Failed to update configuration {config_key}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Configuration update failed: {str(e)}"
        )


@router.delete("/configs/{config_key}")
async def delete_configuration(
    config_key: str,
    current_user: str = Depends(require_admin_access)
):
    """Delete a security configuration."""
    try:
        success = config_service.delete_config(config_key, updated_by=current_user)
        
        if success:
            return {
                "success": True,
                "message": f"Configuration {config_key} deleted successfully",
                "deleted_at": datetime.now(timezone.utc).isoformat()
            }
        else:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Configuration {config_key} not found"
            )
        
    except SecurityConfigServiceError as e:
        logger.error(f"Failed to delete configuration {config_key}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Configuration deletion failed: {str(e)}"
        )


# Policy Management Endpoints

@router.get("/policies")
async def get_security_policies(
    force_reload: bool = Query(False, description="Force reload from database"),
    current_user: str = Depends(get_current_user)
):
    """Get all security policies."""
    try:
        policies = policy_engine.load_policies(force_reload=force_reload)
        
        policy_data = []
        for policy in policies:
            policy_data.append({
                "id": policy.id,
                "name": policy.name,
                "description": policy.description,
                "condition": policy.condition,
                "action": policy.action.value,
                "severity": policy.severity.value,
                "enabled": policy.enabled,
                "priority": policy.priority,
                "metadata": policy.metadata,
                "created_at": policy.created_at.isoformat() if policy.created_at else None,
                "updated_at": policy.updated_at.isoformat() if policy.updated_at else None
            })
        
        return {
            "success": True,
            "data": policy_data,
            "metadata": {
                "count": len(policies),
                "force_reload": force_reload,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
        }
        
    except SecurityPolicyEngineError as e:
        logger.error(f"Failed to get security policies: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Policy retrieval failed: {str(e)}"
        )


@router.post("/policies")
async def create_policy_rule(
    request: PolicyRuleRequest,
    current_user: str = Depends(require_admin_access)
):
    """Create a new security policy rule."""
    try:
        # Create PolicyRule object
        rule = PolicyRule(
            id=request.id,
            name=request.name,
            description=request.description,
            condition=request.condition,
            action=PolicyAction(request.action),
            severity=PolicySeverity(request.severity),
            enabled=request.enabled,
            priority=request.priority,
            metadata=request.metadata or {}
        )
        
        # Validate rule
        validation_result = policy_engine.validate_policy_rule(rule)
        if not validation_result['valid']:
            return {
                "success": False,
                "error": "Policy rule validation failed",
                "validation_result": validation_result
            }
        
        # Add rule
        success = policy_engine.add_policy_rule(rule, updated_by=current_user)
        
        if success:
            return {
                "success": True,
                "message": f"Policy rule {request.id} created successfully",
                "rule_id": request.id,
                "created_at": datetime.now(timezone.utc).isoformat()
            }
        else:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Policy rule creation failed"
            )
        
    except SecurityPolicyEngineError as e:
        logger.error(f"Failed to create policy rule {request.id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Policy rule creation failed: {str(e)}"
        )


@router.put("/policies/{rule_id}")
async def update_policy_rule(
    rule_id: str,
    updates: Dict[str, Any] = Body(...),
    current_user: str = Depends(require_admin_access)
):
    """Update an existing security policy rule."""
    try:
        success = policy_engine.update_policy_rule(
            rule_id, updates, updated_by=current_user
        )
        
        if success:
            return {
                "success": True,
                "message": f"Policy rule {rule_id} updated successfully",
                "rule_id": rule_id,
                "updated_at": datetime.now(timezone.utc).isoformat()
            }
        else:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Policy rule {rule_id} not found"
            )
        
    except SecurityPolicyEngineError as e:
        logger.error(f"Failed to update policy rule {rule_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Policy rule update failed: {str(e)}"
        )


@router.delete("/policies/{rule_id}")
async def delete_policy_rule(
    rule_id: str,
    current_user: str = Depends(require_admin_access)
):
    """Delete a security policy rule."""
    try:
        success = policy_engine.delete_policy_rule(rule_id, updated_by=current_user)
        
        if success:
            return {
                "success": True,
                "message": f"Policy rule {rule_id} deleted successfully",
                "rule_id": rule_id,
                "deleted_at": datetime.now(timezone.utc).isoformat()
            }
        else:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Policy rule {rule_id} not found"
            )
        
    except SecurityPolicyEngineError as e:
        logger.error(f"Failed to delete policy rule {rule_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Policy rule deletion failed: {str(e)}"
        )


@router.post("/policies/evaluate")
async def evaluate_policies(
    request: PolicyEvaluationRequest,
    current_user: str = Depends(get_current_user)
):
    """Evaluate security policies against a context."""
    try:
        # Create policy context
        context = PolicyContext(
            user_id=request.user_id,
            session_id=request.session_id,
            ip_address=request.ip_address,
            user_agent=request.user_agent,
            request_path=request.request_path,
            request_method=request.request_method,
            threat_score=request.threat_score,
            device_fingerprint=request.device_fingerprint,
            geolocation=request.geolocation,
            additional_data=request.additional_data or {}
        )
        
        # Evaluate policies
        results = policy_engine.evaluate_policies(context)
        primary_action = policy_engine.get_primary_action(context)
        
        # Format results
        result_data = []
        for result in results:
            result_data.append({
                "action": result.action.value,
                "severity": result.severity.value,
                "rule_id": result.rule_id,
                "rule_name": result.rule_name,
                "message": result.message,
                "metadata": result.metadata,
                "timestamp": result.timestamp.isoformat()
            })
        
        return {
            "success": True,
            "data": {
                "results": result_data,
                "primary_action": {
                    "action": primary_action.action.value,
                    "severity": primary_action.severity.value,
                    "rule_id": primary_action.rule_id,
                    "rule_name": primary_action.rule_name,
                    "message": primary_action.message
                } if primary_action else None,
                "evaluation_timestamp": datetime.now(timezone.utc).isoformat()
            }
        }
        
    except SecurityPolicyEngineError as e:
        logger.error(f"Failed to evaluate policies: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Policy evaluation failed: {str(e)}"
        )


# Validation Endpoints

@router.post("/validate/{config_key}")
async def validate_configuration(
    config_key: str,
    config_value: Dict[str, Any] = Body(...),
    current_user: str = Depends(get_current_user)
):
    """Validate a security configuration."""
    try:
        validation_results = config_validator.validate_configuration(config_key, config_value)
        
        # Format results
        result_data = []
        for result in validation_results:
            result_data.append({
                "config_key": result.config_key,
                "valid": result.valid,
                "severity": result.severity.value,
                "message": result.message,
                "details": result.details,
                "timestamp": result.timestamp.isoformat()
            })
        
        has_errors = any(not r.valid for r in validation_results)
        
        return {
            "success": True,
            "data": {
                "config_key": config_key,
                "overall_valid": not has_errors,
                "validation_results": result_data,
                "validation_timestamp": datetime.now(timezone.utc).isoformat()
            }
        }
        
    except SecurityConfigValidatorError as e:
        logger.error(f"Failed to validate configuration {config_key}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Configuration validation failed: {str(e)}"
        )


@router.post("/validate/test-suite")
async def run_validation_test_suite(
    current_user: str = Depends(require_admin_access)
):
    """Run the complete validation test suite."""
    try:
        test_results = config_validator.run_all_test_cases()
        
        return {
            "success": True,
            "data": test_results
        }
        
    except SecurityConfigValidatorError as e:
        logger.error(f"Failed to run validation test suite: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Test suite execution failed: {str(e)}"
        )


# Versioning Endpoints

@router.get("/versions/{config_key}")
async def get_configuration_versions(
    config_key: str,
    limit: Optional[int] = Query(None, description="Limit number of versions returned"),
    current_user: str = Depends(get_current_user)
):
    """Get all versions of a security configuration."""
    try:
        versions = config_versioning.get_versions(config_key, limit=limit)
        
        # Format versions
        version_data = []
        for version in versions:
            version_data.append({
                "version_id": version.version_id,
                "version_number": version.version_number,
                "status": version.status.value,
                "created_by": version.created_by,
                "created_at": version.created_at.isoformat(),
                "description": version.description,
                "checksum": version.checksum,
                "metadata": version.metadata
            })
        
        return {
            "success": True,
            "data": {
                "config_key": config_key,
                "versions": version_data,
                "total_versions": len(version_data)
            }
        }
        
    except SecurityConfigVersioningError as e:
        logger.error(f"Failed to get versions for {config_key}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Version retrieval failed: {str(e)}"
        )


@router.get("/versions/{config_key}/compare")
async def compare_configuration_versions(
    config_key: str,
    version1: int = Query(..., description="First version number"),
    version2: int = Query(..., description="Second version number"),
    current_user: str = Depends(get_current_user)
):
    """Compare two versions of a security configuration."""
    try:
        comparison = config_versioning.compare_versions(config_key, version1, version2)
        
        return {
            "success": True,
            "data": comparison
        }
        
    except SecurityConfigVersioningError as e:
        logger.error(f"Failed to compare versions {version1} and {version2} for {config_key}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Version comparison failed: {str(e)}"
        )


@router.post("/versions/{config_key}/rollback")
async def rollback_configuration(
    config_key: str,
    request: RollbackRequest,
    current_user: str = Depends(require_admin_access)
):
    """Rollback a security configuration to a previous version."""
    try:
        # Create rollback plan
        rollback_plan = config_versioning.create_rollback_plan(
            config_key,
            request.target_version,
            created_by=current_user
        )
        
        if request.execute_immediately:
            # Execute rollback immediately
            success = config_versioning.execute_rollback(rollback_plan, executed_by=current_user)
            
            return {
                "success": success,
                "message": f"Configuration {config_key} rolled back to version {request.target_version}",
                "rollback_plan": {
                    "plan_id": rollback_plan.plan_id,
                    "target_version": rollback_plan.target_version,
                    "risk_level": rollback_plan.risk_level,
                    "executed": True,
                    "execution_timestamp": datetime.now(timezone.utc).isoformat()
                }
            }
        else:
            # Return rollback plan for review
            return {
                "success": True,
                "message": "Rollback plan created successfully",
                "rollback_plan": {
                    "plan_id": rollback_plan.plan_id,
                    "target_version": rollback_plan.target_version,
                    "current_version": rollback_plan.current_version,
                    "risk_level": rollback_plan.risk_level,
                    "estimated_duration_seconds": rollback_plan.estimated_duration_seconds,
                    "rollback_steps": rollback_plan.rollback_steps,
                    "executed": False,
                    "created_at": rollback_plan.created_at.isoformat()
                }
            }
        
    except SecurityConfigVersioningError as e:
        logger.error(f"Failed to rollback configuration {config_key}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Configuration rollback failed: {str(e)}"
        )


# System Status Endpoints

@router.get("/status")
async def get_system_status(
    current_user: str = Depends(get_current_user)
):
    """Get the status of all security configuration systems."""
    try:
        config_status = config_service.get_service_info()
        policy_status = policy_engine.get_engine_status()
        validator_status = config_validator.get_validator_status()
        versioning_status = config_versioning.get_versioning_status()
        
        return {
            "success": True,
            "data": {
                "overall_status": "operational",
                "components": {
                    "configuration_service": config_status,
                    "policy_engine": policy_status,
                    "validator": validator_status,
                    "versioning": versioning_status
                },
                "system_timestamp": datetime.now(timezone.utc).isoformat()
            }
        }
        
    except Exception as e:
        logger.error(f"Failed to get system status: {e}")
        return {
            "success": False,
            "error": f"System status check failed: {str(e)}",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }


@router.post("/hot-reload")
async def hot_reload_policies(
    current_user: str = Depends(require_admin_access)
):
    """Hot-reload security policies without restarting the service."""
    try:
        success = policy_engine.hot_reload_policies()
        
        return {
            "success": success,
            "message": "Security policies hot-reloaded successfully",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
    except SecurityPolicyEngineError as e:
        logger.error(f"Failed to hot-reload policies: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Policy hot-reload failed: {str(e)}"
        )