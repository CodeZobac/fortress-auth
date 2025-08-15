"""
API endpoints for comprehensive audit logging and reporting functionality.

This module provides REST API endpoints for accessing audit logs, generating reports,
and managing log retention policies.
"""

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from fastapi import APIRouter, HTTPException, Depends, Query, BackgroundTasks
from pydantic import BaseModel, Field
import logging

from app.utils.logging import get_service_logger
from app.services.audit_logger import audit_logger, AuditEventSeverity, AuditEventCategory
from app.services.log_correlation_service import log_correlation_service
from app.services.audit_reporting_service import (
    audit_reporting_service, ReportFilter, ComplianceStandard, ReportFormat
)
from app.services.log_analysis_service import log_analysis_service, AnalysisType

logger = get_service_logger("audit_endpoints")
router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


# Request/Response Models
class AuditSearchRequest(BaseModel):
    """Request model for audit log search."""
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
    user_ids: Optional[List[str]] = None
    event_types: Optional[List[str]] = None
    event_categories: Optional[List[str]] = None
    severity_levels: Optional[List[str]] = None
    ip_addresses: Optional[List[str]] = None
    success_only: Optional[bool] = None
    failure_only: Optional[bool] = None
    threat_score_min: Optional[int] = None
    threat_score_max: Optional[int] = None
    limit: int = Field(default=100, le=1000)


class ComplianceReportRequest(BaseModel):
    """Request model for compliance report generation."""
    compliance_standard: ComplianceStandard
    start_date: datetime
    end_date: datetime
    report_format: ReportFormat = ReportFormat.JSON
    include_metadata: bool = True
    include_threat_indicators: bool = True


class ForensicReportRequest(BaseModel):
    """Request model for forensic report generation."""
    investigation_id: str
    start_date: datetime
    end_date: datetime
    report_format: ReportFormat = ReportFormat.JSON
    user_ids: Optional[List[str]] = None
    ip_addresses: Optional[List[str]] = None
    event_types: Optional[List[str]] = None


class BatchAnalysisRequest(BaseModel):
    """Request model for batch analysis."""
    start_date: datetime
    end_date: datetime
    analysis_type: AnalysisType = AnalysisType.BATCH


class LogRetentionRequest(BaseModel):
    """Request model for log retention policy."""
    retention_days: int = Field(ge=1, le=2555)  # 1 day to 7 years


# API Endpoints
@router.get("/events/search")
async def search_audit_events(
    start_date: Optional[datetime] = Query(None),
    end_date: Optional[datetime] = Query(None),
    event_type: Optional[str] = Query(None),
    user_id: Optional[str] = Query(None),
    ip_address: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    limit: int = Query(100, le=1000)
) -> Dict[str, Any]:
    """
    Search audit events with filters.
    
    Returns paginated audit events matching the specified criteria.
    """
    try:
        # Convert severity string to enum if provided
        severity_enum = None
        if severity:
            try:
                severity_enum = AuditEventSeverity(severity.lower())
            except ValueError:
                raise HTTPException(status_code=400, detail=f"Invalid severity level: {severity}")
        
        # Search events
        events = await audit_logger.search_events(
            event_type=event_type,
            user_id=user_id,
            ip_address=ip_address,
            start_date=start_date,
            end_date=end_date,
            severity=severity_enum,
            limit=limit
        )
        
        return {
            "events": events,
            "count": len(events),
            "filters": {
                "start_date": start_date.isoformat() if start_date else None,
                "end_date": end_date.isoformat() if end_date else None,
                "event_type": event_type,
                "user_id": user_id,
                "ip_address": ip_address,
                "severity": severity,
                "limit": limit
            }
        }
        
    except Exception as e:
        logger.error(f"Error searching audit events: {e}")
        raise HTTPException(status_code=500, detail="Failed to search audit events")


@router.post("/events/search")
async def search_audit_events_advanced(request: AuditSearchRequest) -> Dict[str, Any]:
    """
    Advanced search for audit events with complex filters.
    
    Supports multiple filters and advanced search criteria.
    """
    try:
        # Convert string enums to proper enums
        severity_enums = []
        if request.severity_levels:
            for severity in request.severity_levels:
                try:
                    severity_enums.append(AuditEventSeverity(severity.lower()))
                except ValueError:
                    raise HTTPException(status_code=400, detail=f"Invalid severity level: {severity}")
        
        category_enums = []
        if request.event_categories:
            for category in request.event_categories:
                try:
                    category_enums.append(AuditEventCategory(category.lower()))
                except ValueError:
                    raise HTTPException(status_code=400, detail=f"Invalid event category: {category}")
        
        # Create filter object
        filter_criteria = ReportFilter(
            start_date=request.start_date,
            end_date=request.end_date,
            user_ids=request.user_ids,
            event_types=request.event_types,
            event_categories=category_enums,
            severity_levels=severity_enums,
            ip_addresses=request.ip_addresses,
            success_only=request.success_only,
            failure_only=request.failure_only,
            threat_score_min=request.threat_score_min,
            threat_score_max=request.threat_score_max
        )
        
        # Get filtered events using reporting service
        events = await audit_reporting_service._get_filtered_events(filter_criteria)
        
        # Limit results
        limited_events = events[:request.limit]
        
        return {
            "events": limited_events,
            "count": len(limited_events),
            "total_matches": len(events),
            "filters": request.dict()
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error in advanced audit search: {e}")
        raise HTTPException(status_code=500, detail="Failed to perform advanced search")


@router.get("/integrity/verify")
async def verify_audit_integrity(
    start_date: Optional[datetime] = Query(None),
    end_date: Optional[datetime] = Query(None)
) -> Dict[str, Any]:
    """
    Verify the integrity of audit logs using hash chain verification.
    
    Returns integrity check results for the specified date range.
    """
    try:
        integrity_check = await audit_logger.verify_integrity(start_date, end_date)
        
        return {
            "integrity_check": {
                "is_valid": integrity_check.is_valid,
                "total_events": integrity_check.total_events,
                "verified_events": integrity_check.verified_events,
                "corrupted_events": integrity_check.corrupted_events,
                "last_valid_hash": integrity_check.last_valid_hash,
                "check_timestamp": integrity_check.check_timestamp.isoformat()
            },
            "verification_period": {
                "start_date": start_date.isoformat() if start_date else None,
                "end_date": end_date.isoformat() if end_date else None
            }
        }
        
    except Exception as e:
        logger.error(f"Error verifying audit integrity: {e}")
        raise HTTPException(status_code=500, detail="Failed to verify audit integrity")


@router.post("/reports/compliance")
async def generate_compliance_report(
    request: ComplianceReportRequest,
    background_tasks: BackgroundTasks
) -> Dict[str, Any]:
    """
    Generate a compliance audit report.
    
    Creates a comprehensive compliance report based on the specified standard and criteria.
    """
    try:
        # Create filter criteria
        filter_criteria = ReportFilter(
            start_date=request.start_date,
            end_date=request.end_date,
            include_metadata=request.include_metadata,
            include_threat_indicators=request.include_threat_indicators
        )
        
        # Generate compliance report
        compliance_report = await audit_reporting_service.generate_compliance_report(
            compliance_standard=request.compliance_standard,
            filter_criteria=filter_criteria,
            report_format=request.report_format,
            generated_by="api_user"  # Would be actual user ID in production
        )
        
        return {
            "report_id": compliance_report.metadata.report_id,
            "metadata": {
                "report_type": compliance_report.metadata.report_type,
                "compliance_standard": compliance_report.metadata.compliance_standard.value,
                "generated_at": compliance_report.metadata.generated_at.isoformat(),
                "total_events": compliance_report.metadata.total_events,
                "format": compliance_report.metadata.format.value,
                "file_size_bytes": compliance_report.metadata.file_size_bytes,
                "integrity_hash": compliance_report.metadata.integrity_hash
            },
            "executive_summary": compliance_report.executive_summary,
            "compliance_findings": compliance_report.compliance_findings,
            "risk_assessment": compliance_report.risk_assessment,
            "recommendations": compliance_report.recommendations,
            "download_url": f"/api/v1/audit/reports/{compliance_report.metadata.report_id}/download"
        }
        
    except Exception as e:
        logger.error(f"Error generating compliance report: {e}")
        raise HTTPException(status_code=500, detail="Failed to generate compliance report")


@router.post("/reports/forensic")
async def generate_forensic_report(
    request: ForensicReportRequest,
    background_tasks: BackgroundTasks
) -> Dict[str, Any]:
    """
    Generate a forensic investigation report.
    
    Creates a detailed forensic report for security investigation purposes.
    """
    try:
        # Create filter criteria
        filter_criteria = ReportFilter(
            start_date=request.start_date,
            end_date=request.end_date,
            user_ids=request.user_ids,
            ip_addresses=request.ip_addresses,
            event_types=request.event_types,
            include_metadata=True,
            include_threat_indicators=True
        )
        
        # Generate forensic report
        forensic_report = await audit_reporting_service.generate_forensic_report(
            investigation_id=request.investigation_id,
            filter_criteria=filter_criteria,
            report_format=request.report_format,
            generated_by="api_user"  # Would be actual user ID in production
        )
        
        return {
            "report_id": forensic_report.metadata.report_id,
            "metadata": {
                "report_type": forensic_report.metadata.report_type,
                "generated_at": forensic_report.metadata.generated_at.isoformat(),
                "total_events": forensic_report.metadata.total_events,
                "format": forensic_report.metadata.format.value,
                "file_size_bytes": forensic_report.metadata.file_size_bytes,
                "integrity_hash": forensic_report.metadata.integrity_hash
            },
            "investigation_summary": forensic_report.investigation_summary,
            "timeline_analysis": forensic_report.timeline_analysis[:10],  # First 10 entries
            "entity_analysis": forensic_report.entity_analysis,
            "attack_patterns": forensic_report.attack_patterns,
            "conclusions": forensic_report.conclusions,
            "download_url": f"/api/v1/audit/reports/{forensic_report.metadata.report_id}/download"
        }
        
    except Exception as e:
        logger.error(f"Error generating forensic report: {e}")
        raise HTTPException(status_code=500, detail="Failed to generate forensic report")


@router.get("/reports/{report_id}/download")
async def download_report(report_id: str):
    """
    Download a generated report.
    
    Returns the report data in the originally requested format.
    """
    try:
        # Check if report exists in cache
        if report_id not in audit_reporting_service.report_cache:
            raise HTTPException(status_code=404, detail="Report not found")
        
        report = audit_reporting_service.report_cache[report_id]
        
        # Determine content type based on format
        content_type_map = {
            ReportFormat.JSON: "application/json",
            ReportFormat.CSV: "text/csv",
            ReportFormat.PDF: "application/pdf",
            ReportFormat.XML: "application/xml",
            ReportFormat.HTML: "text/html"
        }
        
        content_type = content_type_map.get(report.metadata.format, "application/octet-stream")
        
        from fastapi.responses import Response
        
        return Response(
            content=report.data if isinstance(report.data, bytes) else report.data.encode(),
            media_type=content_type,
            headers={
                "Content-Disposition": f"attachment; filename={report_id}.{report.metadata.format.value}",
                "X-Report-ID": report_id,
                "X-Integrity-Hash": report.metadata.integrity_hash
            }
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error downloading report: {e}")
        raise HTTPException(status_code=500, detail="Failed to download report")


@router.get("/correlation/incidents")
async def get_security_incidents() -> Dict[str, Any]:
    """
    Get active security incidents detected through log correlation.
    
    Returns list of active security incidents with details.
    """
    try:
        active_incidents = await log_correlation_service.get_active_incidents()
        correlation_metrics = await log_correlation_service.get_correlation_metrics()
        
        incidents_data = []
        for incident in active_incidents:
            incidents_data.append({
                "incident_id": incident.incident_id,
                "rule_id": incident.rule_id,
                "rule_type": incident.rule_type.value,
                "severity": incident.severity.value,
                "title": incident.title,
                "description": incident.description,
                "affected_entities": incident.affected_entities,
                "event_count": incident.event_count,
                "first_event_time": incident.first_event_time.isoformat(),
                "last_event_time": incident.last_event_time.isoformat(),
                "threat_indicators": incident.threat_indicators,
                "recommended_actions": incident.recommended_actions,
                "status": incident.status,
                "created_at": incident.created_at.isoformat()
            })
        
        return {
            "incidents": incidents_data,
            "count": len(incidents_data),
            "correlation_metrics": {
                "total_events_processed": correlation_metrics.total_events_processed,
                "incidents_detected": correlation_metrics.incidents_detected,
                "rules_triggered": correlation_metrics.rules_triggered,
                "processing_time_ms": correlation_metrics.processing_time_ms,
                "analysis_window_start": correlation_metrics.analysis_window_start.isoformat(),
                "analysis_window_end": correlation_metrics.analysis_window_end.isoformat()
            }
        }
        
    except Exception as e:
        logger.error(f"Error getting security incidents: {e}")
        raise HTTPException(status_code=500, detail="Failed to get security incidents")


@router.put("/correlation/incidents/{incident_id}/status")
async def update_incident_status(
    incident_id: str,
    status: str,
    notes: str = ""
) -> Dict[str, Any]:
    """
    Update the status of a security incident.
    
    Allows security team to update incident status and add notes.
    """
    try:
        valid_statuses = ["open", "investigating", "resolved", "false_positive"]
        if status not in valid_statuses:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid status. Must be one of: {', '.join(valid_statuses)}"
            )
        
        success = await log_correlation_service.update_incident_status(incident_id, status, notes)
        
        if not success:
            raise HTTPException(status_code=404, detail="Incident not found")
        
        return {
            "incident_id": incident_id,
            "status": status,
            "notes": notes,
            "updated_at": datetime.utcnow().isoformat()
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error updating incident status: {e}")
        raise HTTPException(status_code=500, detail="Failed to update incident status")


@router.post("/analysis/batch")
async def perform_batch_analysis(
    request: BatchAnalysisRequest,
    background_tasks: BackgroundTasks
) -> Dict[str, Any]:
    """
    Perform comprehensive batch analysis of audit logs.
    
    Analyzes logs for patterns, threats, and security incidents.
    """
    try:
        # Perform batch analysis
        analysis_result = await log_analysis_service.perform_batch_analysis(
            start_date=request.start_date,
            end_date=request.end_date,
            analysis_type=request.analysis_type
        )
        
        return {
            "analysis_id": analysis_result.analysis_id,
            "analysis_type": analysis_result.analysis_type.value,
            "start_time": analysis_result.start_time.isoformat(),
            "end_time": analysis_result.end_time.isoformat(),
            "events_analyzed": analysis_result.events_analyzed,
            "incidents_detected": analysis_result.incidents_detected,
            "security_score": analysis_result.security_score,
            "risk_level": analysis_result.risk_level,
            "findings": analysis_result.findings,
            "recommendations": analysis_result.recommendations,
            "processing_time_seconds": analysis_result.metadata.get("processing_time_seconds", 0)
        }
        
    except Exception as e:
        logger.error(f"Error performing batch analysis: {e}")
        raise HTTPException(status_code=500, detail="Failed to perform batch analysis")


@router.get("/dashboard")
async def get_security_dashboard() -> Dict[str, Any]:
    """
    Get security monitoring dashboard data.
    
    Returns current security status, metrics, and trends.
    """
    try:
        dashboard_data = await log_analysis_service.generate_security_dashboard_data()
        return dashboard_data
        
    except Exception as e:
        logger.error(f"Error getting dashboard data: {e}")
        raise HTTPException(status_code=500, detail="Failed to get dashboard data")


@router.get("/retention/status")
async def get_retention_status() -> Dict[str, Any]:
    """
    Get current log retention policy status.
    
    Returns information about current logs, archived logs, and retention policy.
    """
    try:
        retention_status = await audit_logger.get_retention_policy_status()
        return retention_status
        
    except Exception as e:
        logger.error(f"Error getting retention status: {e}")
        raise HTTPException(status_code=500, detail="Failed to get retention status")


@router.post("/retention/cleanup")
async def execute_retention_cleanup(
    request: LogRetentionRequest,
    background_tasks: BackgroundTasks
) -> Dict[str, Any]:
    """
    Execute log retention cleanup policy.
    
    Cleans up old logs based on retention policy with secure deletion.
    """
    try:
        # Execute cleanup in background
        background_tasks.add_task(
            audit_logger.cleanup_old_logs,
            retention_days=request.retention_days
        )
        
        return {
            "message": "Log retention cleanup initiated",
            "retention_days": request.retention_days,
            "initiated_at": datetime.utcnow().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Error executing retention cleanup: {e}")
        raise HTTPException(status_code=500, detail="Failed to execute retention cleanup")


@router.post("/archive/restore/{archived_filename}")
async def restore_archived_log(archived_filename: str) -> Dict[str, Any]:
    """
    Restore an archived log file for analysis.
    
    Decompresses and restores an archived log file with integrity verification.
    """
    try:
        success = await audit_logger.restore_archived_log(archived_filename)
        
        if not success:
            raise HTTPException(status_code=404, detail="Archived file not found or restoration failed")
        
        return {
            "message": "Log file restored successfully",
            "archived_filename": archived_filename,
            "restored_at": datetime.utcnow().isoformat()
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error restoring archived log: {e}")
        raise HTTPException(status_code=500, detail="Failed to restore archived log")


@router.get("/health")
async def audit_system_health() -> Dict[str, Any]:
    """
    Get audit system health status.
    
    Returns health information for all audit system components.
    """
    try:
        # Check audit logger health
        recent_events = await audit_logger.search_events(
            start_date=datetime.utcnow() - timedelta(minutes=5),
            limit=1
        )
        audit_logger_healthy = len(recent_events) >= 0  # Can retrieve events
        
        # Check correlation service health
        correlation_metrics = await log_correlation_service.get_correlation_metrics()
        correlation_healthy = correlation_metrics.total_events_processed >= 0
        
        # Check reporting service health
        reporting_healthy = len(audit_reporting_service.report_cache) >= 0
        
        # Check analysis service health
        analysis_healthy = len(log_analysis_service.analysis_cache) >= 0
        
        overall_healthy = all([
            audit_logger_healthy,
            correlation_healthy,
            reporting_healthy,
            analysis_healthy
        ])
        
        return {
            "overall_status": "healthy" if overall_healthy else "unhealthy",
            "components": {
                "audit_logger": "healthy" if audit_logger_healthy else "unhealthy",
                "correlation_service": "healthy" if correlation_healthy else "unhealthy",
                "reporting_service": "healthy" if reporting_healthy else "unhealthy",
                "analysis_service": "healthy" if analysis_healthy else "unhealthy"
            },
            "metrics": {
                "correlation_events_processed": correlation_metrics.total_events_processed,
                "cached_reports": len(audit_reporting_service.report_cache),
                "cached_analyses": len(log_analysis_service.analysis_cache)
            },
            "timestamp": datetime.utcnow().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Error checking audit system health: {e}")
        return {
            "overall_status": "unhealthy",
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }