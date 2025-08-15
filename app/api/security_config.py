"""
Security Configuration Management API Endpoints

This module provides REST API endpoints for managing security configurations,
policies, and audit trails through the integrated security management system.
"""

from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException, Depends, Query, Body
from pydantic import BaseModel, Field
import logging

from ..core.security_manager import integrated_security_manager
from ..core.policy_engine import ThreatContext, ThreatLevel
from ..core.config_validator import ValidationSeverity

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/security", tags=["Security Configuration"])


# Pydantic models for API requests/responses
class ConfigurationResponse(BaseModel):
    """Configuration response model"""
    name: str
    data: Dict[str, Any]
    version: Optional[str] = None
    last_updated: Optional[datetime] = None


class ConfigurationUpdateRequest(BaseModel):
    """Configuration update request model"""
    data: Dict[str, Any]
    description: Optional[str] = None
    require_approval: bool = False


class ThreatEvaluationRequest(BaseModel):
    """Threat evaluation request model"""
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    endpoint: Optional[str] = None
    method: Optional[str] = None
    threat_score: int = Field(default=0, ge=0, le=100)
    failed_attempts: int = Field(default=0, ge=0)
    suspicious_patterns: List[str] = Field(default_factory=list)
    threat_indicators: Dict[str, Any] = Field(default_factory=dict)


class ValidationResponse(BaseModel):
    """Validation response model"""
    configuration: str
    issues_count: int
    critical_issues: int
    error_issues: int
    warning_issues: int
    issues: List[Dict[str, Any]]


class SystemHealthResponse(BaseModel):
    """System health response model"""
    initialized: bool
    hot_reload_enabled: bool
    hash_chain_integrity: bool
    total_configurations: int
    total_policy_rules: int
    total_audit_events: int
    pending_change_requests: int


# Dependency to ensure system is initialized
async def ensure_initialized():
    """Ensure the security system is initialized"""
    if not integrated_security_manager._initialized:
        raise HTTPException(
            status_code=503,
            detail="Security management system not initialized"
        )


# Configuration Management Endpoints
@router.get("/configurations", response_model=List[str])
async def list_configurations(_: None = Depends(ensure_initialized)):
    """List all available security configurations"""
    try:
        configs = integrated_security_manager.config_manager.export_config()
        return list(configs.keys())
    except Exception as e:
        logger.error(f"Error listing configurations: {e}")
        raise HTTPException(status_code=500, detail="Failed to list configurations")


@router.get("/configurations/{config_name}", response_model=ConfigurationResponse)
async def get_configuration(
    config_name: str,
    _: None = Depends(ensure_initialized)
):
    """Get a specific security configuration"""
    try:
        config_data = await integrated_security_manager.get_configuration(config_name)
        if not config_data:
            raise HTTPException(status_code=404, detail=f"Configuration '{config_name}' not found")
        
        # Get version information
        versions = integrated_security_manager.config_manager.get_version_history(config_name)
        current_version = versions[-1].version if versions else None
        last_updated = versions[-1].timestamp if versions else None
        
        return ConfigurationResponse(
            name=config_name,
            data=config_data,
            version=current_version,
            last_updated=last_updated
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting configuration {config_name}: {e}")
        raise HTTPException(status_code=500, detail="Failed to get configuration")


@router.put("/configurations/{config_name}")
async def update_configuration(
    config_name: str,
    request: ConfigurationUpdateRequest,
    user_id: Optional[str] = Query(None, description="User ID performing the update"),
    _: None = Depends(ensure_initialized)
):
    """Update a security configuration"""
    try:
        success = await integrated_security_manager.update_configuration(
            config_name=config_name,
            config_data=request.data,
            user_id=user_id,
            description=request.description,
            require_approval=request.require_approval
        )
        
        if not success:
            raise HTTPException(status_code=400, detail="Configuration update failed")
        
        return {"message": f"Configuration '{config_name}' updated successfully"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error updating configuration {config_name}: {e}")
        raise HTTPException(status_code=500, detail="Failed to update configuration")


@router.post("/configurations/{config_name}/rollback")
async def rollback_configuration(
    config_name: str,
    target_version: str = Body(..., embed=True),
    user_id: Optional[str] = Query(None, description="User ID performing the rollback"),
    _: None = Depends(ensure_initialized)
):
    """Rollback a configuration to a previous version"""
    try:
        success = await integrated_security_manager.rollback_configuration(
            config_name=config_name,
            target_version=target_version,
            user_id=user_id
        )
        
        if not success:
            raise HTTPException(status_code=400, detail="Configuration rollback failed")
        
        return {"message": f"Configuration '{config_name}' rolled back to {target_version}"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error rolling back configuration {config_name}: {e}")
        raise HTTPException(status_code=500, detail="Failed to rollback configuration")


# Policy Engine Endpoints
@router.post("/threat-evaluation")
async def evaluate_threat(
    request: ThreatEvaluationRequest,
    user_id: Optional[str] = Query(None, description="User ID performing the evaluation"),
    _: None = Depends(ensure_initialized)
):
    """Evaluate a threat context against security policies"""
    try:
        # Create threat context
        threat_context = ThreatContext(
            user_id=request.user_id,
            session_id=request.session_id,
            ip_address=request.ip_address,
            user_agent=request.user_agent,
            endpoint=request.endpoint,
            method=request.method,
            timestamp=datetime.now(timezone.utc),
            threat_score=request.threat_score,
            failed_attempts=request.failed_attempts,
            suspicious_patterns=request.suspicious_patterns,
            threat_indicators=request.threat_indicators
        )
        
        # Evaluate threat
        executions = await integrated_security_manager.evaluate_threat(
            context=threat_context,
            user_id=user_id
        )
        
        # Format response
        response = {
            "threat_score": request.threat_score,
            "policies_executed": len(executions),
            "executions": [
                {
                    "rule_id": exec.rule_id,
                    "rule_name": exec.rule_name,
                    "actions_taken": [action.value for action in exec.actions_taken],
                    "threat_level": exec.threat_level.value,
                    "success": exec.success,
                    "execution_time": exec.execution_time.isoformat()
                }
                for exec in executions
            ]
        }
        
        return response
    except Exception as e:
        logger.error(f"Error evaluating threat: {e}")
        raise HTTPException(status_code=500, detail="Failed to evaluate threat")


@router.get("/policies")
async def list_policies(
    enabled_only: bool = Query(False, description="Return only enabled policies"),
    _: None = Depends(ensure_initialized)
):
    """List all security policy rules"""
    try:
        rules = integrated_security_manager.policy_engine.list_rules(enabled_only=enabled_only)
        
        return [
            {
                "id": rule.id,
                "name": rule.name,
                "description": rule.description,
                "priority": rule.priority,
                "enabled": rule.enabled,
                "threat_level": rule.threat_level.value,
                "actions": [action.value for action in rule.actions],
                "created_at": rule.created_at.isoformat() if rule.created_at else None,
                "updated_at": rule.updated_at.isoformat() if rule.updated_at else None
            }
            for rule in rules
        ]
    except Exception as e:
        logger.error(f"Error listing policies: {e}")
        raise HTTPException(status_code=500, detail="Failed to list policies")


# Validation Endpoints
@router.post("/validate", response_model=List[ValidationResponse])
async def validate_configurations(
    config_names: Optional[List[str]] = Body(None, description="Specific configurations to validate"),
    user_id: Optional[str] = Query(None, description="User ID performing validation"),
    _: None = Depends(ensure_initialized)
):
    """Validate security configurations"""
    try:
        if config_names:
            # Validate specific configurations
            validation_results = {}
            for config_name in config_names:
                config_data = await integrated_security_manager.get_configuration(config_name)
                if config_data:
                    issues = await integrated_security_manager.validator.validate_configuration(
                        config_name, config_data
                    )
                    validation_results[config_name] = issues
        else:
            # Validate all configurations
            validation_results = await integrated_security_manager.validate_all_configurations(user_id)
        
        # Format response
        response = []
        for config_name, issues in validation_results.items():
            critical_issues = len([i for i in issues if i.severity == ValidationSeverity.CRITICAL])
            error_issues = len([i for i in issues if i.severity == ValidationSeverity.ERROR])
            warning_issues = len([i for i in issues if i.severity == ValidationSeverity.WARNING])
            
            response.append(ValidationResponse(
                configuration=config_name,
                issues_count=len(issues),
                critical_issues=critical_issues,
                error_issues=error_issues,
                warning_issues=warning_issues,
                issues=[
                    {
                        "severity": issue.severity.value,
                        "category": issue.category,
                        "message": issue.message,
                        "field": issue.field,
                        "suggestion": issue.suggestion,
                        "code": issue.code
                    }
                    for issue in issues
                ]
            ))
        
        return response
    except Exception as e:
        logger.error(f"Error validating configurations: {e}")
        raise HTTPException(status_code=500, detail="Failed to validate configurations")


@router.post("/test")
async def run_security_tests(
    test_names: Optional[List[str]] = Body(None, description="Specific tests to run"),
    user_id: Optional[str] = Query(None, description="User ID performing tests"),
    _: None = Depends(ensure_initialized)
):
    """Run security configuration tests"""
    try:
        test_results = await integrated_security_manager.run_security_tests(
            test_names=test_names,
            user_id=user_id
        )
        
        # Format response
        response = {
            "total_tests": len(test_results),
            "passed": len([t for t in test_results if t.result.value == "pass"]),
            "failed": len([t for t in test_results if t.result.value == "fail"]),
            "errors": len([t for t in test_results if t.result.value == "error"]),
            "skipped": len([t for t in test_results if t.result.value == "skip"]),
            "tests": [
                {
                    "name": test.test_name,
                    "result": test.result.value,
                    "execution_time": test.execution_time,
                    "message": test.message,
                    "details": test.details,
                    "timestamp": test.timestamp.isoformat() if test.timestamp else None
                }
                for test in test_results
            ]
        }
        
        return response
    except Exception as e:
        logger.error(f"Error running security tests: {e}")
        raise HTTPException(status_code=500, detail="Failed to run security tests")


# Audit and Reporting Endpoints
@router.get("/audit/events")
async def get_audit_events(
    start_date: Optional[datetime] = Query(None, description="Start date for audit events"),
    end_date: Optional[datetime] = Query(None, description="End date for audit events"),
    event_types: Optional[List[str]] = Query(None, description="Event types to filter"),
    resource_type: Optional[str] = Query(None, description="Resource type to filter"),
    user_id_filter: Optional[str] = Query(None, alias="user_id", description="User ID to filter"),
    limit: int = Query(100, ge=1, le=1000, description="Maximum number of events"),
    _: None = Depends(ensure_initialized)
):
    """Get audit events with optional filters"""
    try:
        # Convert string event types to enum if provided
        event_type_enums = None
        if event_types:
            from ..core.audit_manager import AuditEventType
            event_type_enums = []
            for event_type in event_types:
                try:
                    event_type_enums.append(AuditEventType(event_type))
                except ValueError:
                    logger.warning(f"Invalid event type: {event_type}")
        
        events = integrated_security_manager.audit_manager.get_audit_events(
            start_date=start_date,
            end_date=end_date,
            event_types=event_type_enums,
            resource_type=resource_type,
            user_id=user_id_filter,
            limit=limit
        )
        
        return [
            {
                "id": event.id,
                "timestamp": event.timestamp.isoformat(),
                "event_type": event.event_type.value,
                "severity": event.severity.value,
                "user_id": event.user_id,
                "session_id": event.session_id,
                "ip_address": event.ip_address,
                "resource_type": event.resource_type,
                "resource_id": event.resource_id,
                "action": event.action,
                "success": event.success,
                "details": event.details
            }
            for event in events
        ]
    except Exception as e:
        logger.error(f"Error getting audit events: {e}")
        raise HTTPException(status_code=500, detail="Failed to get audit events")


@router.get("/reports/security")
async def generate_security_report(
    start_date: Optional[datetime] = Query(None, description="Report start date"),
    end_date: Optional[datetime] = Query(None, description="Report end date"),
    user_id: Optional[str] = Query(None, description="User ID generating report"),
    _: None = Depends(ensure_initialized)
):
    """Generate comprehensive security report"""
    try:
        # Default to last 24 hours if no dates provided
        if not end_date:
            end_date = datetime.now(timezone.utc)
        if not start_date:
            start_date = end_date - timedelta(hours=24)
        
        report = await integrated_security_manager.generate_security_report(
            start_date=start_date,
            end_date=end_date,
            user_id=user_id
        )
        
        return report
    except Exception as e:
        logger.error(f"Error generating security report: {e}")
        raise HTTPException(status_code=500, detail="Failed to generate security report")


# System Health Endpoint
@router.get("/health", response_model=SystemHealthResponse)
async def get_system_health():
    """Get security system health status"""
    try:
        health = integrated_security_manager.get_system_health()
        
        return SystemHealthResponse(
            initialized=health["initialized"],
            hot_reload_enabled=health["hot_reload_enabled"],
            hash_chain_integrity=health["integrity"]["hash_chain_valid"],
            total_configurations=health["statistics"]["total_configurations"],
            total_policy_rules=health["statistics"]["total_policy_rules"],
            total_audit_events=health["statistics"]["total_audit_events"],
            pending_change_requests=health["statistics"]["pending_change_requests"]
        )
    except Exception as e:
        logger.error(f"Error getting system health: {e}")
        raise HTTPException(status_code=500, detail="Failed to get system health")


# Initialize endpoint
@router.post("/initialize")
async def initialize_system(
    enable_hot_reload: bool = Body(True, embed=True)
):
    """Initialize the security management system"""
    try:
        if integrated_security_manager._initialized:
            return {"message": "Security system already initialized"}
        
        success = await integrated_security_manager.initialize(enable_hot_reload=enable_hot_reload)
        
        if success:
            return {"message": "Security system initialized successfully"}
        else:
            raise HTTPException(status_code=500, detail="Failed to initialize security system")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error initializing security system: {e}")
        raise HTTPException(status_code=500, detail="Failed to initialize security system")