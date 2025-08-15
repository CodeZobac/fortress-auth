"""
Security Monitoring and Alerting API Endpoints.

This module provides REST API endpoints for:
- Real-time security dashboard data
- Security metrics and analytics
- Alert management and configuration
- Incident response operations
- Security reporting and compliance
"""

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from fastapi import APIRouter, HTTPException, Depends, Query, Body
from pydantic import BaseModel, Field
import logging

from app.utils.logging import get_service_logger

logger = get_service_logger("security_monitoring_endpoints")
from app.services.security_monitoring_dashboard import (
    security_monitoring_dashboard,
    MetricType,
    TrendDirection
)
from app.services.security_alerting_service import (
    security_alerting_service,
    AlertChannel,
    AlertSeverity,
    AlertStatus
)
from app.services.incident_response_service import (
    incident_response_service,
    IncidentSeverity,
    IncidentStatus,
    IncidentCategory
)
from app.services.security_reporting_service import (
    security_reporting_service,
    ReportType,
    ReportFormat,
    ComplianceFramework
)

logger = get_service_logger("security_monitoring_endpoints")
router = APIRouter(prefix="/security", tags=["security-monitoring"])


# Pydantic models for request/response validation
class DashboardRequest(BaseModel):
    time_window_hours: int = Field(default=24, ge=1, le=168)  # 1 hour to 1 week
    refresh_cache: bool = Field(default=False)


class AlertCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    description: str = Field(..., min_length=1, max_length=1000)
    severity: AlertSeverity
    channels: List[AlertChannel] = Field(default=[])
    recipients: List[str] = Field(default=[])
    event_data: Optional[Dict[str, Any]] = Field(default=None)


class AlertAcknowledgeRequest(BaseModel):
    acknowledged_by: str = Field(..., min_length=1)
    notes: Optional[str] = Field(default=None, max_length=500)


class AlertResolveRequest(BaseModel):
    resolved_by: str = Field(..., min_length=1)
    resolution_notes: Optional[str] = Field(default=None, max_length=500)


class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    description: str = Field(..., min_length=1, max_length=1000)
    category: IncidentCategory
    severity: IncidentSeverity
    source_event_id: Optional[str] = Field(default=None)
    threat_indicators: Optional[Dict[str, Any]] = Field(default=None)
    affected_users: Optional[List[str]] = Field(default=None)
    affected_systems: Optional[List[str]] = Field(default=None)


class IncidentUpdateRequest(BaseModel):
    new_status: IncidentStatus
    updated_by: str = Field(..., min_length=1)
    notes: Optional[str] = Field(default=None, max_length=500)


class IncidentAssignRequest(BaseModel):
    assigned_to: str = Field(..., min_length=1)
    assigned_by: str = Field(..., min_length=1)


class IncidentNoteRequest(BaseModel):
    note: str = Field(..., min_length=1, max_length=1000)
    added_by: str = Field(..., min_length=1)
    note_type: str = Field(default="investigation")


class ReportGenerateRequest(BaseModel):
    report_type: ReportType
    time_period_days: int = Field(default=30, ge=1, le=365)
    compliance_frameworks: Optional[List[ComplianceFramework]] = Field(default=None)
    include_trends: bool = Field(default=True)
    include_post_mortem: bool = Field(default=True)


class ReportExportRequest(BaseModel):
    format: ReportFormat
    include_raw_data: bool = Field(default=False)


# Dashboard endpoints
@router.get("/dashboard")
async def get_security_dashboard(
    time_window_hours: int = Query(default=24, ge=1, le=168),
    refresh_cache: bool = Query(default=False)
):
    """
    Get comprehensive security dashboard data.
    
    Returns real-time security metrics, threat visualization, and system status.
    """
    try:
        dashboard_data = await security_monitoring_dashboard.get_dashboard_data(
            time_window_hours=time_window_hours,
            refresh_cache=refresh_cache
        )
        
        return {
            "success": True,
            "data": {
                "overview_metrics": dashboard_data.overview_metrics,
                "threat_visualization": {
                    "timeline_data": dashboard_data.threat_visualization.timeline_data,
                    "geographic_data": dashboard_data.threat_visualization.geographic_data,
                    "threat_categories": dashboard_data.threat_visualization.threat_categories,
                    "risk_distribution": dashboard_data.threat_visualization.risk_distribution,
                    "active_incidents": dashboard_data.threat_visualization.active_incidents,
                    "top_threat_sources": dashboard_data.threat_visualization.top_threat_sources,
                    "security_alerts": dashboard_data.threat_visualization.security_alerts
                },
                "real_time_events": dashboard_data.real_time_events,
                "security_trends": dashboard_data.security_trends,
                "compliance_status": dashboard_data.compliance_status,
                "system_health": dashboard_data.system_health,
                "last_updated": dashboard_data.last_updated.isoformat()
            }
        }
        
    except Exception as e:
        logger.error(f"Error getting security dashboard: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get dashboard data: {str(e)}")


@router.get("/dashboard/realtime")
async def get_realtime_metrics():
    """
    Get real-time security metrics for live dashboard updates.
    
    Returns current threat levels, active sessions, and immediate security status.
    """
    try:
        metrics = await security_monitoring_dashboard.get_real_time_metrics()
        
        return {
            "success": True,
            "data": metrics
        }
        
    except Exception as e:
        logger.error(f"Error getting real-time metrics: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get real-time metrics: {str(e)}")


# Alert management endpoints
@router.get("/alerts")
async def get_active_alerts(
    severity_filter: Optional[AlertSeverity] = Query(default=None),
    status_filter: Optional[AlertStatus] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000)
):
    """
    Get active security alerts with optional filters.
    
    Returns list of security alerts matching the specified criteria.
    """
    try:
        alerts = await security_alerting_service.get_active_alerts(
            severity_filter=severity_filter,
            status_filter=status_filter,
            limit=limit
        )
        
        # Convert alerts to serializable format
        alert_data = []
        for alert in alerts:
            alert_data.append({
                "id": alert.id,
                "rule_id": alert.rule_id,
                "title": alert.title,
                "description": alert.description,
                "severity": alert.severity.value,
                "status": alert.status.value,
                "channels": [c.value for c in alert.channels],
                "recipients": alert.recipients,
                "created_at": alert.created_at.isoformat(),
                "sent_at": alert.sent_at.isoformat() if alert.sent_at else None,
                "acknowledged_at": alert.acknowledged_at.isoformat() if alert.acknowledged_at else None,
                "acknowledged_by": alert.acknowledged_by,
                "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
                "resolved_by": alert.resolved_by,
                "delivery_attempts": alert.delivery_attempts,
                "correlation_id": alert.correlation_id,
                "event_data": alert.event_data,
                "metadata": alert.metadata
            })
        
        return {
            "success": True,
            "data": {
                "alerts": alert_data,
                "total_count": len(alert_data)
            }
        }
        
    except Exception as e:
        logger.error(f"Error getting active alerts: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get alerts: {str(e)}")


@router.post("/alerts")
async def create_manual_alert(request: AlertCreateRequest):
    """
    Create manual security alert.
    
    Allows security analysts to create custom alerts for specific situations.
    """
    try:
        alert_id = await security_alerting_service.create_manual_alert(
            title=request.title,
            description=request.description,
            severity=request.severity,
            channels=request.channels,
            recipients=request.recipients,
            event_data=request.event_data,
            created_by="api_user"  # This would come from authentication context
        )
        
        return {
            "success": True,
            "data": {
                "alert_id": alert_id,
                "message": "Alert created successfully"
            }
        }
        
    except Exception as e:
        logger.error(f"Error creating manual alert: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to create alert: {str(e)}")


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: str, request: AlertAcknowledgeRequest):
    """
    Acknowledge security alert.
    
    Marks an alert as acknowledged by a security analyst.
    """
    try:
        success = await security_alerting_service.acknowledge_alert(
            alert_id=alert_id,
            acknowledged_by=request.acknowledged_by,
            notes=request.notes
        )
        
        if not success:
            raise HTTPException(status_code=404, detail="Alert not found or already acknowledged")
        
        return {
            "success": True,
            "data": {
                "message": "Alert acknowledged successfully"
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error acknowledging alert {alert_id}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to acknowledge alert: {str(e)}")


@router.post("/alerts/{alert_id}/resolve")
async def resolve_alert(alert_id: str, request: AlertResolveRequest):
    """
    Resolve security alert.
    
    Marks an alert as resolved with optional resolution notes.
    """
    try:
        success = await security_alerting_service.resolve_alert(
            alert_id=alert_id,
            resolved_by=request.resolved_by,
            resolution_notes=request.resolution_notes
        )
        
        if not success:
            raise HTTPException(status_code=404, detail="Alert not found or already resolved")
        
        return {
            "success": True,
            "data": {
                "message": "Alert resolved successfully"
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error resolving alert {alert_id}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to resolve alert: {str(e)}")


@router.get("/alerts/statistics")
async def get_alert_statistics(
    time_window_hours: int = Query(default=24, ge=1, le=168)
):
    """
    Get alert statistics for monitoring dashboard.
    
    Returns alert metrics, distribution, and performance data.
    """
    try:
        statistics = await security_alerting_service.get_alert_statistics(
            time_window_hours=time_window_hours
        )
        
        return {
            "success": True,
            "data": statistics
        }
        
    except Exception as e:
        logger.error(f"Error getting alert statistics: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get alert statistics: {str(e)}")


# Incident management endpoints
@router.get("/incidents")
async def get_active_incidents(
    severity_filter: Optional[IncidentSeverity] = Query(default=None),
    status_filter: Optional[IncidentStatus] = Query(default=None),
    assigned_to: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000)
):
    """
    Get active security incidents with optional filters.
    
    Returns list of security incidents matching the specified criteria.
    """
    try:
        incidents = await incident_response_service.get_active_incidents(
            severity_filter=severity_filter,
            status_filter=status_filter,
            assigned_to=assigned_to,
            limit=limit
        )
        
        # Convert incidents to serializable format
        incident_data = []
        for incident in incidents:
            incident_data.append({
                "id": incident.id,
                "title": incident.title,
                "description": incident.description,
                "category": incident.category.value,
                "severity": incident.severity.value,
                "status": incident.status.value,
                "playbook_id": incident.playbook_id,
                "source_event_id": incident.source_event_id,
                "affected_users": incident.affected_users,
                "affected_systems": incident.affected_systems,
                "threat_indicators": incident.threat_indicators,
                "assigned_to": incident.assigned_to,
                "created_at": incident.created_at.isoformat(),
                "updated_at": incident.updated_at.isoformat(),
                "resolved_at": incident.resolved_at.isoformat() if incident.resolved_at else None,
                "closed_at": incident.closed_at.isoformat() if incident.closed_at else None,
                "timeline_count": len(incident.timeline),
                "response_actions_count": len(incident.response_actions),
                "escalation_count": len(incident.escalation_history),
                "metadata": incident.metadata
            })
        
        return {
            "success": True,
            "data": {
                "incidents": incident_data,
                "total_count": len(incident_data)
            }
        }
        
    except Exception as e:
        logger.error(f"Error getting active incidents: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get incidents: {str(e)}")


@router.post("/incidents")
async def create_incident(request: IncidentCreateRequest):
    """
    Create new security incident.
    
    Creates a security incident with automated response based on configured playbooks.
    """
    try:
        incident_id = await incident_response_service.create_incident(
            title=request.title,
            description=request.description,
            category=request.category,
            severity=request.severity,
            source_event_id=request.source_event_id,
            threat_indicators=request.threat_indicators,
            affected_users=request.affected_users,
            affected_systems=request.affected_systems,
            created_by="api_user"  # This would come from authentication context
        )
        
        return {
            "success": True,
            "data": {
                "incident_id": incident_id,
                "message": "Incident created successfully"
            }
        }
        
    except Exception as e:
        logger.error(f"Error creating incident: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to create incident: {str(e)}")


@router.get("/incidents/{incident_id}")
async def get_incident_details(incident_id: str):
    """
    Get detailed information about a specific incident.
    
    Returns complete incident data including timeline, response actions, and escalation history.
    """
    try:
        # Get incident from active incidents
        incidents = await incident_response_service.get_active_incidents(limit=1000)
        incident = next((i for i in incidents if i.id == incident_id), None)
        
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found")
        
        return {
            "success": True,
            "data": {
                "id": incident.id,
                "title": incident.title,
                "description": incident.description,
                "category": incident.category.value,
                "severity": incident.severity.value,
                "status": incident.status.value,
                "playbook_id": incident.playbook_id,
                "source_event_id": incident.source_event_id,
                "affected_users": incident.affected_users,
                "affected_systems": incident.affected_systems,
                "threat_indicators": incident.threat_indicators,
                "timeline": incident.timeline,
                "response_actions": incident.response_actions,
                "escalation_history": incident.escalation_history,
                "assigned_to": incident.assigned_to,
                "created_at": incident.created_at.isoformat(),
                "updated_at": incident.updated_at.isoformat(),
                "resolved_at": incident.resolved_at.isoformat() if incident.resolved_at else None,
                "closed_at": incident.closed_at.isoformat() if incident.closed_at else None,
                "metadata": incident.metadata
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting incident details {incident_id}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get incident details: {str(e)}")


@router.put("/incidents/{incident_id}/status")
async def update_incident_status(incident_id: str, request: IncidentUpdateRequest):
    """
    Update incident status.
    
    Updates the status of a security incident with timeline tracking.
    """
    try:
        success = await incident_response_service.update_incident_status(
            incident_id=incident_id,
            new_status=request.new_status,
            updated_by=request.updated_by,
            notes=request.notes
        )
        
        if not success:
            raise HTTPException(status_code=404, detail="Incident not found")
        
        return {
            "success": True,
            "data": {
                "message": "Incident status updated successfully"
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error updating incident status {incident_id}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to update incident status: {str(e)}")


@router.post("/incidents/{incident_id}/assign")
async def assign_incident(incident_id: str, request: IncidentAssignRequest):
    """
    Assign incident to security analyst.
    
    Assigns a security incident to a specific analyst for investigation and response.
    """
    try:
        success = await incident_response_service.assign_incident(
            incident_id=incident_id,
            assigned_to=request.assigned_to,
            assigned_by=request.assigned_by
        )
        
        if not success:
            raise HTTPException(status_code=404, detail="Incident not found")
        
        return {
            "success": True,
            "data": {
                "message": "Incident assigned successfully"
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error assigning incident {incident_id}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to assign incident: {str(e)}")


@router.post("/incidents/{incident_id}/notes")
async def add_incident_note(incident_id: str, request: IncidentNoteRequest):
    """
    Add investigation note to incident.
    
    Adds a note to the incident timeline for documentation and collaboration.
    """
    try:
        success = await incident_response_service.add_incident_note(
            incident_id=incident_id,
            note=request.note,
            added_by=request.added_by,
            note_type=request.note_type
        )
        
        if not success:
            raise HTTPException(status_code=404, detail="Incident not found")
        
        return {
            "success": True,
            "data": {
                "message": "Note added successfully"
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error adding note to incident {incident_id}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to add incident note: {str(e)}")


@router.get("/incidents/statistics")
async def get_incident_statistics(
    time_window_hours: int = Query(default=24, ge=1, le=168)
):
    """
    Get incident statistics for monitoring dashboard.
    
    Returns incident metrics, distribution, and performance data.
    """
    try:
        statistics = await incident_response_service.get_incident_statistics(
            time_window_hours=time_window_hours
        )
        
        return {
            "success": True,
            "data": statistics
        }
        
    except Exception as e:
        logger.error(f"Error getting incident statistics: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get incident statistics: {str(e)}")


# Reporting endpoints
@router.post("/reports/generate")
async def generate_security_report(request: ReportGenerateRequest):
    """
    Generate security report.
    
    Creates a comprehensive security report based on the specified type and parameters.
    """
    try:
        if request.report_type == ReportType.COMPLIANCE_AUDIT:
            report_id = await security_reporting_service.generate_compliance_audit_report(
                time_period_days=request.time_period_days,
                compliance_frameworks=request.compliance_frameworks,
                generated_by="api_user"
            )
        elif request.report_type == ReportType.SECURITY_METRICS:
            report_id = await security_reporting_service.generate_security_metrics_report(
                time_period_days=request.time_period_days,
                include_trends=request.include_trends,
                generated_by="api_user"
            )
        elif request.report_type == ReportType.INCIDENT_SUMMARY:
            report_id = await security_reporting_service.generate_incident_summary_report(
                time_period_days=request.time_period_days,
                include_post_mortem=request.include_post_mortem,
                generated_by="api_user"
            )
        elif request.report_type == ReportType.EXECUTIVE_SUMMARY:
            report_id = await security_reporting_service.generate_executive_summary_report(
                time_period_days=request.time_period_days,
                generated_by="api_user"
            )
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported report type: {request.report_type.value}")
        
        return {
            "success": True,
            "data": {
                "report_id": report_id,
                "message": "Report generation initiated successfully"
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error generating security report: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to generate report: {str(e)}")


@router.get("/reports")
async def get_report_list(
    report_type: Optional[ReportType] = Query(default=None),
    days_back: int = Query(default=30, ge=1, le=365),
    limit: int = Query(default=100, ge=1, le=1000)
):
    """
    Get list of generated reports.
    
    Returns a list of available security reports with metadata.
    """
    try:
        reports = await security_reporting_service.get_report_list(
            report_type=report_type,
            days_back=days_back,
            limit=limit
        )
        
        return {
            "success": True,
            "data": {
                "reports": reports,
                "total_count": len(reports)
            }
        }
        
    except Exception as e:
        logger.error(f"Error getting report list: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get report list: {str(e)}")


@router.get("/reports/{report_id}")
async def get_report_details(report_id: str):
    """
    Get detailed information about a specific report.
    
    Returns complete report data including content and metadata.
    """
    try:
        # Get report from generated reports
        if report_id not in security_reporting_service.generated_reports:
            raise HTTPException(status_code=404, detail="Report not found")
        
        report = security_reporting_service.generated_reports[report_id]
        
        return {
            "success": True,
            "data": {
                "id": report.id,
                "report_type": report.report_type.value,
                "title": report.title,
                "description": report.description,
                "time_period": {
                    "start": report.time_period["start"].isoformat(),
                    "end": report.time_period["end"].isoformat()
                },
                "generated_at": report.generated_at.isoformat(),
                "generated_by": report.generated_by,
                "format": report.format.value,
                "content": report.content,
                "metadata": report.metadata,
                "compliance_frameworks": [f.value for f in report.compliance_frameworks],
                "executive_summary": report.executive_summary,
                "recommendations": report.recommendations,
                "status": report.status,
                "file_size_bytes": report.file_size_bytes
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting report details {report_id}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get report details: {str(e)}")


@router.post("/reports/{report_id}/export")
async def export_report(report_id: str, request: ReportExportRequest):
    """
    Export report in specified format.
    
    Exports a security report in the requested format (PDF, HTML, CSV, etc.).
    """
    try:
        file_content, filename = await security_reporting_service.export_report(
            report_id=report_id,
            format=request.format,
            include_raw_data=request.include_raw_data
        )
        
        # Convert bytes to base64 for JSON response
        import base64
        file_content_b64 = base64.b64encode(file_content).decode('utf-8')
        
        return {
            "success": True,
            "data": {
                "filename": filename,
                "content_type": self._get_content_type(request.format),
                "file_content": file_content_b64,
                "file_size_bytes": len(file_content)
            }
        }
        
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.error(f"Error exporting report {report_id}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to export report: {str(e)}")


def _get_content_type(format: ReportFormat) -> str:
    """Get MIME content type for report format."""
    content_types = {
        ReportFormat.JSON: "application/json",
        ReportFormat.CSV: "text/csv",
        ReportFormat.HTML: "text/html",
        ReportFormat.PDF: "application/pdf",
        ReportFormat.EXCEL: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    }
    return content_types.get(format, "application/octet-stream")


# Health check endpoint
@router.get("/health")
async def security_monitoring_health():
    """
    Get health status of security monitoring services.
    
    Returns the operational status of all security monitoring components.
    """
    try:
        health_status = {
            "security_monitoring_dashboard": security_monitoring_dashboard.is_initialized if hasattr(security_monitoring_dashboard, 'is_initialized') else True,
            "security_alerting_service": security_alerting_service.is_initialized,
            "incident_response_service": incident_response_service.is_initialized,
            "security_reporting_service": security_reporting_service.is_initialized,
            "timestamp": datetime.utcnow().isoformat()
        }
        
        overall_healthy = all(health_status[key] for key in health_status if key != "timestamp")
        
        return {
            "success": True,
            "data": {
                "overall_status": "healthy" if overall_healthy else "degraded",
                "services": health_status
            }
        }
        
    except Exception as e:
        logger.error(f"Error checking security monitoring health: {e}")
        return {
            "success": False,
            "data": {
                "overall_status": "error",
                "error": str(e),
                "timestamp": datetime.utcnow().isoformat()
            }
        }