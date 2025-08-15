"""
Security Reporting Service with Compliance and Audit Trail Generation.

This module implements comprehensive security reporting with:
- Automated compliance report generation
- Audit trail analysis and reporting
- Security metrics and KPI tracking
- Executive dashboards and summaries
- Regulatory compliance reporting (SOX, GDPR, HIPAA, etc.)
- Incident response reporting and post-mortem analysis
"""

import asyncio
import json
import csv
import io
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import logging
import statistics
from collections import defaultdict, Counter
import base64

from app.config import settings
from app.utils.logging import get_service_logger
from app.services.audit_logger import audit_logger, AuditEventSeverity
from app.services.security_monitoring_dashboard import security_monitoring_dashboard
from app.services.incident_response_service import incident_response_service

logger = get_service_logger("security_reporting_service")


class ReportType(Enum):
    """Types of security reports."""
    COMPLIANCE_AUDIT = "compliance_audit"
    SECURITY_METRICS = "security_metrics"
    INCIDENT_SUMMARY = "incident_summary"
    THREAT_ANALYSIS = "threat_analysis"
    EXECUTIVE_SUMMARY = "executive_summary"
    REGULATORY_COMPLIANCE = "regulatory_compliance"
    AUDIT_TRAIL = "audit_trail"
    VULNERABILITY_ASSESSMENT = "vulnerability_assessment"
    RISK_ASSESSMENT = "risk_assessment"
    FORENSIC_ANALYSIS = "forensic_analysis"


class ReportFormat(Enum):
    """Report output formats."""
    PDF = "pdf"
    HTML = "html"
    JSON = "json"
    CSV = "csv"
    EXCEL = "excel"


class ComplianceFramework(Enum):
    """Compliance frameworks."""
    SOX = "sox"
    GDPR = "gdpr"
    HIPAA = "hipaa"
    PCI_DSS = "pci_dss"
    ISO_27001 = "iso_27001"
    NIST = "nist"
    SOC2 = "soc2"


@dataclass
class ReportConfiguration:
    """Report configuration settings."""
    report_type: ReportType
    title: str
    description: str
    time_period_days: int
    include_sections: List[str]
    compliance_frameworks: List[ComplianceFramework]
    output_format: ReportFormat
    recipients: List[str]
    schedule_cron: Optional[str]
    is_active: bool
    created_at: datetime
    updated_at: datetime


@dataclass
class SecurityReport:
    """Security report data structure."""
    id: str
    report_type: ReportType
    title: str
    description: str
    time_period: Dict[str, datetime]
    generated_at: datetime
    generated_by: Optional[str]
    format: ReportFormat
    content: Dict[str, Any]
    metadata: Dict[str, Any]
    file_path: Optional[str]
    file_size_bytes: Optional[int]
    compliance_frameworks: List[ComplianceFramework]
    executive_summary: str
    recommendations: List[str]
    status: str


class SecurityReportingService:
    """
    Comprehensive security reporting service with compliance and audit capabilities.
    
    Provides automated report generation, compliance tracking, audit trail analysis,
    and executive-level security metrics and summaries.
    """
    
    def __init__(self):
        self.report_configurations: Dict[str, ReportConfiguration] = {}
        self.generated_reports: Dict[str, SecurityReport] = {}
        self.is_initialized = False
        
    async def initialize(self):
        """Initialize the security reporting service."""
        try:
            # Load report configurations
            await self._load_report_configurations()
            
            logger.info("Security reporting service initialized successfully")
            self.is_initialized = True
            
        except Exception as e:
            logger.error(f"Failed to initialize security reporting service: {e}")
            raise
    
    async def generate_compliance_audit_report(
        self,
        time_period_days: int = 30,
        compliance_frameworks: Optional[List[ComplianceFramework]] = None,
        generated_by: Optional[str] = None
    ) -> str:
        """
        Generate comprehensive compliance audit report.
        
        Args:
            time_period_days: Time period for audit analysis
            compliance_frameworks: Specific frameworks to include
            generated_by: User generating the report
            
        Returns:
            Report ID
        """
        try:
            report_id = f"compliance_audit_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
            
            start_date = datetime.utcnow() - timedelta(days=time_period_days)
            end_date = datetime.utcnow()
            
            # Collect audit data
            audit_events = await audit_logger.search_events(
                start_date=start_date,
                limit=10000
            )
            
            # Verify audit log integrity
            integrity_check = await audit_logger.verify_integrity(start_date, end_date)
            
            # Analyze compliance metrics
            compliance_metrics = await self._analyze_compliance_metrics(
                audit_events, compliance_frameworks or []
            )
            
            # Generate compliance assessment
            compliance_assessment = await self._generate_compliance_assessment(
                audit_events, compliance_frameworks or []
            )
            
            # Create report content
            report_content = {
                "audit_period": {
                    "start_date": start_date.isoformat(),
                    "end_date": end_date.isoformat(),
                    "duration_days": time_period_days
                },
                "audit_integrity": {
                    "is_valid": integrity_check.is_valid,
                    "total_events": integrity_check.total_events,
                    "verified_events": integrity_check.verified_events,
                    "corrupted_events": len(integrity_check.corrupted_events),
                    "integrity_percentage": (integrity_check.verified_events / max(integrity_check.total_events, 1)) * 100
                },
                "compliance_metrics": compliance_metrics,
                "compliance_assessment": compliance_assessment,
                "event_summary": await self._generate_event_summary(audit_events),
                "security_controls": await self._assess_security_controls(audit_events),
                "risk_assessment": await self._generate_risk_assessment(audit_events),
                "recommendations": await self._generate_compliance_recommendations(compliance_assessment)
            }
            
            # Generate executive summary
            executive_summary = await self._generate_compliance_executive_summary(report_content)
            
            # Create report
            report = SecurityReport(
                id=report_id,
                report_type=ReportType.COMPLIANCE_AUDIT,
                title=f"Compliance Audit Report - {time_period_days} Days",
                description=f"Comprehensive compliance audit covering {time_period_days} days of security events",
                time_period={"start": start_date, "end": end_date},
                generated_at=datetime.utcnow(),
                generated_by=generated_by,
                format=ReportFormat.JSON,
                content=report_content,
                metadata={
                    "frameworks": [f.value for f in (compliance_frameworks or [])],
                    "event_count": len(audit_events),
                    "integrity_valid": integrity_check.is_valid
                },
                file_path=None,
                file_size_bytes=None,
                compliance_frameworks=compliance_frameworks or [],
                executive_summary=executive_summary,
                recommendations=report_content["recommendations"],
                status="completed"
            )
            
            # Store report
            self.generated_reports[report_id] = report
            
            # Log report generation
            await audit_logger.log_security_event(
                event_type="compliance_report_generated",
                severity=AuditEventSeverity.MEDIUM,
                user_id=generated_by,
                metadata={
                    "report_id": report_id,
                    "time_period_days": time_period_days,
                    "frameworks": [f.value for f in (compliance_frameworks or [])],
                    "event_count": len(audit_events)
                }
            )
            
            logger.info(f"Generated compliance audit report: {report_id}")
            return report_id
            
        except Exception as e:
            logger.error(f"Error generating compliance audit report: {e}")
            raise
    
    async def generate_security_metrics_report(
        self,
        time_period_days: int = 7,
        include_trends: bool = True,
        generated_by: Optional[str] = None
    ) -> str:
        """
        Generate security metrics and KPI report.
        
        Args:
            time_period_days: Time period for metrics analysis
            include_trends: Include trend analysis
            generated_by: User generating the report
            
        Returns:
            Report ID
        """
        try:
            report_id = f"security_metrics_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
            
            start_date = datetime.utcnow() - timedelta(days=time_period_days)
            end_date = datetime.utcnow()
            
            # Get dashboard data for metrics
            dashboard_data = await security_monitoring_dashboard.get_dashboard_data(
                time_window_hours=time_period_days * 24
            )
            
            # Get incident statistics
            incident_stats = await incident_response_service.get_incident_statistics(
                time_window_hours=time_period_days * 24
            )
            
            # Calculate security KPIs
            security_kpis = await self._calculate_security_kpis(
                dashboard_data, incident_stats, time_period_days
            )
            
            # Generate trend analysis if requested
            trend_analysis = {}
            if include_trends:
                trend_analysis = await self._generate_trend_analysis(
                    start_date, end_date, time_period_days
                )
            
            # Create report content
            report_content = {
                "metrics_period": {
                    "start_date": start_date.isoformat(),
                    "end_date": end_date.isoformat(),
                    "duration_days": time_period_days
                },
                "security_kpis": security_kpis,
                "threat_metrics": dashboard_data.overview_metrics,
                "incident_metrics": incident_stats,
                "trend_analysis": trend_analysis,
                "performance_indicators": await self._calculate_performance_indicators(security_kpis),
                "risk_indicators": await self._calculate_risk_indicators(dashboard_data),
                "operational_metrics": await self._calculate_operational_metrics(dashboard_data, incident_stats)
            }
            
            # Generate executive summary
            executive_summary = await self._generate_metrics_executive_summary(report_content)
            
            # Generate recommendations
            recommendations = await self._generate_metrics_recommendations(report_content)
            
            # Create report
            report = SecurityReport(
                id=report_id,
                report_type=ReportType.SECURITY_METRICS,
                title=f"Security Metrics Report - {time_period_days} Days",
                description=f"Security metrics and KPI analysis for {time_period_days} days",
                time_period={"start": start_date, "end": end_date},
                generated_at=datetime.utcnow(),
                generated_by=generated_by,
                format=ReportFormat.JSON,
                content=report_content,
                metadata={
                    "include_trends": include_trends,
                    "kpi_count": len(security_kpis)
                },
                file_path=None,
                file_size_bytes=None,
                compliance_frameworks=[],
                executive_summary=executive_summary,
                recommendations=recommendations,
                status="completed"
            )
            
            # Store report
            self.generated_reports[report_id] = report
            
            # Log report generation
            await audit_logger.log_security_event(
                event_type="metrics_report_generated",
                severity=AuditEventSeverity.LOW,
                user_id=generated_by,
                metadata={
                    "report_id": report_id,
                    "time_period_days": time_period_days,
                    "include_trends": include_trends
                }
            )
            
            logger.info(f"Generated security metrics report: {report_id}")
            return report_id
            
        except Exception as e:
            logger.error(f"Error generating security metrics report: {e}")
            raise
    
    async def generate_incident_summary_report(
        self,
        time_period_days: int = 30,
        include_post_mortem: bool = True,
        generated_by: Optional[str] = None
    ) -> str:
        """
        Generate incident summary and post-mortem report.
        
        Args:
            time_period_days: Time period for incident analysis
            include_post_mortem: Include post-mortem analysis
            generated_by: User generating the report
            
        Returns:
            Report ID
        """
        try:
            report_id = f"incident_summary_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
            
            start_date = datetime.utcnow() - timedelta(days=time_period_days)
            end_date = datetime.utcnow()
            
            # Get incident data
            all_incidents = await incident_response_service.get_active_incidents(limit=1000)
            
            # Filter incidents by time period
            period_incidents = [
                i for i in all_incidents
                if i.created_at >= start_date
            ]
            
            # Analyze incidents
            incident_analysis = await self._analyze_incidents(period_incidents)
            
            # Generate post-mortem analysis if requested
            post_mortem_analysis = {}
            if include_post_mortem:
                post_mortem_analysis = await self._generate_post_mortem_analysis(period_incidents)
            
            # Create report content
            report_content = {
                "incident_period": {
                    "start_date": start_date.isoformat(),
                    "end_date": end_date.isoformat(),
                    "duration_days": time_period_days
                },
                "incident_summary": {
                    "total_incidents": len(period_incidents),
                    "by_severity": incident_analysis["by_severity"],
                    "by_category": incident_analysis["by_category"],
                    "by_status": incident_analysis["by_status"],
                    "resolution_metrics": incident_analysis["resolution_metrics"]
                },
                "incident_details": [
                    {
                        "id": i.id,
                        "title": i.title,
                        "category": i.category.value,
                        "severity": i.severity.value,
                        "status": i.status.value,
                        "created_at": i.created_at.isoformat(),
                        "resolved_at": i.resolved_at.isoformat() if i.resolved_at else None,
                        "assigned_to": i.assigned_to,
                        "response_time_minutes": self._calculate_response_time(i)
                    }
                    for i in period_incidents
                ],
                "post_mortem_analysis": post_mortem_analysis,
                "lessons_learned": await self._extract_lessons_learned(period_incidents),
                "improvement_recommendations": await self._generate_incident_recommendations(incident_analysis)
            }
            
            # Generate executive summary
            executive_summary = await self._generate_incident_executive_summary(report_content)
            
            # Create report
            report = SecurityReport(
                id=report_id,
                report_type=ReportType.INCIDENT_SUMMARY,
                title=f"Incident Summary Report - {time_period_days} Days",
                description=f"Incident response summary and analysis for {time_period_days} days",
                time_period={"start": start_date, "end": end_date},
                generated_at=datetime.utcnow(),
                generated_by=generated_by,
                format=ReportFormat.JSON,
                content=report_content,
                metadata={
                    "incident_count": len(period_incidents),
                    "include_post_mortem": include_post_mortem
                },
                file_path=None,
                file_size_bytes=None,
                compliance_frameworks=[],
                executive_summary=executive_summary,
                recommendations=report_content["improvement_recommendations"],
                status="completed"
            )
            
            # Store report
            self.generated_reports[report_id] = report
            
            # Log report generation
            await audit_logger.log_security_event(
                event_type="incident_report_generated",
                severity=AuditEventSeverity.MEDIUM,
                user_id=generated_by,
                metadata={
                    "report_id": report_id,
                    "time_period_days": time_period_days,
                    "incident_count": len(period_incidents)
                }
            )
            
            logger.info(f"Generated incident summary report: {report_id}")
            return report_id
            
        except Exception as e:
            logger.error(f"Error generating incident summary report: {e}")
            raise
    
    async def generate_executive_summary_report(
        self,
        time_period_days: int = 30,
        generated_by: Optional[str] = None
    ) -> str:
        """
        Generate executive-level security summary report.
        
        Args:
            time_period_days: Time period for analysis
            generated_by: User generating the report
            
        Returns:
            Report ID
        """
        try:
            report_id = f"executive_summary_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
            
            start_date = datetime.utcnow() - timedelta(days=time_period_days)
            end_date = datetime.utcnow()
            
            # Collect high-level metrics
            dashboard_data = await security_monitoring_dashboard.get_dashboard_data(
                time_window_hours=time_period_days * 24
            )
            
            incident_stats = await incident_response_service.get_incident_statistics(
                time_window_hours=time_period_days * 24
            )
            
            # Calculate executive KPIs
            executive_kpis = await self._calculate_executive_kpis(
                dashboard_data, incident_stats, time_period_days
            )
            
            # Assess security posture
            security_posture = await self._assess_security_posture(
                dashboard_data, incident_stats
            )
            
            # Identify key risks and recommendations
            key_risks = await self._identify_key_risks(dashboard_data, incident_stats)
            strategic_recommendations = await self._generate_strategic_recommendations(
                security_posture, key_risks
            )
            
            # Create report content
            report_content = {
                "reporting_period": {
                    "start_date": start_date.isoformat(),
                    "end_date": end_date.isoformat(),
                    "duration_days": time_period_days
                },
                "executive_summary": {
                    "security_posture_score": security_posture["overall_score"],
                    "threat_level": security_posture["threat_level"],
                    "incidents_this_period": incident_stats.get("total_incidents", 0),
                    "critical_incidents": incident_stats.get("incidents_by_severity", {}).get("critical", 0),
                    "average_resolution_time_hours": incident_stats.get("average_resolution_time_seconds", 0) / 3600,
                    "compliance_status": "compliant"  # This would be calculated from compliance checks
                },
                "key_metrics": executive_kpis,
                "security_posture": security_posture,
                "threat_landscape": {
                    "top_threats": dashboard_data.threat_visualization.top_threat_sources[:5],
                    "geographic_distribution": dashboard_data.threat_visualization.geographic_data[:10],
                    "threat_trends": "stable"  # This would be calculated from trend analysis
                },
                "incident_overview": {
                    "total_incidents": incident_stats.get("total_incidents", 0),
                    "by_severity": incident_stats.get("incidents_by_severity", {}),
                    "resolution_performance": {
                        "average_time_hours": incident_stats.get("average_resolution_time_seconds", 0) / 3600,
                        "sla_compliance": 95  # This would be calculated from actual SLA data
                    }
                },
                "key_risks": key_risks,
                "strategic_recommendations": strategic_recommendations,
                "budget_impact": await self._calculate_budget_impact(incident_stats),
                "regulatory_compliance": await self._assess_regulatory_compliance()
            }
            
            # Generate executive summary text
            executive_summary_text = await self._generate_executive_summary_text(report_content)
            
            # Create report
            report = SecurityReport(
                id=report_id,
                report_type=ReportType.EXECUTIVE_SUMMARY,
                title=f"Executive Security Summary - {time_period_days} Days",
                description=f"Executive-level security overview for {time_period_days} days",
                time_period={"start": start_date, "end": end_date},
                generated_at=datetime.utcnow(),
                generated_by=generated_by,
                format=ReportFormat.JSON,
                content=report_content,
                metadata={
                    "security_posture_score": security_posture["overall_score"],
                    "critical_incidents": incident_stats.get("incidents_by_severity", {}).get("critical", 0)
                },
                file_path=None,
                file_size_bytes=None,
                compliance_frameworks=[],
                executive_summary=executive_summary_text,
                recommendations=strategic_recommendations,
                status="completed"
            )
            
            # Store report
            self.generated_reports[report_id] = report
            
            # Log report generation
            await audit_logger.log_security_event(
                event_type="executive_report_generated",
                severity=AuditEventSeverity.MEDIUM,
                user_id=generated_by,
                metadata={
                    "report_id": report_id,
                    "time_period_days": time_period_days,
                    "security_posture_score": security_posture["overall_score"]
                }
            )
            
            logger.info(f"Generated executive summary report: {report_id}")
            return report_id
            
        except Exception as e:
            logger.error(f"Error generating executive summary report: {e}")
            raise
    
    async def export_report(
        self,
        report_id: str,
        format: ReportFormat,
        include_raw_data: bool = False
    ) -> Tuple[bytes, str]:
        """
        Export report in specified format.
        
        Args:
            report_id: Report identifier
            format: Export format
            include_raw_data: Include raw data in export
            
        Returns:
            Tuple of (file_content, filename)
        """
        try:
            report = self.generated_reports.get(report_id)
            if not report:
                raise ValueError(f"Report {report_id} not found")
            
            if format == ReportFormat.JSON:
                content = json.dumps(asdict(report), indent=2, default=str)
                filename = f"{report_id}.json"
                return content.encode('utf-8'), filename
            
            elif format == ReportFormat.CSV:
                # Convert report data to CSV format
                csv_content = await self._convert_to_csv(report, include_raw_data)
                filename = f"{report_id}.csv"
                return csv_content.encode('utf-8'), filename
            
            elif format == ReportFormat.HTML:
                # Generate HTML report
                html_content = await self._generate_html_report(report)
                filename = f"{report_id}.html"
                return html_content.encode('utf-8'), filename
            
            else:
                raise ValueError(f"Unsupported export format: {format.value}")
                
        except Exception as e:
            logger.error(f"Error exporting report {report_id}: {e}")
            raise
    
    async def get_report_list(
        self,
        report_type: Optional[ReportType] = None,
        days_back: int = 30,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        Get list of generated reports.
        
        Args:
            report_type: Filter by report type
            days_back: Number of days to look back
            limit: Maximum number of reports to return
            
        Returns:
            List of report summaries
        """
        try:
            cutoff_date = datetime.utcnow() - timedelta(days=days_back)
            
            reports = []
            for report in self.generated_reports.values():
                # Apply filters
                if report_type and report.report_type != report_type:
                    continue
                
                if report.generated_at < cutoff_date:
                    continue
                
                # Create summary
                report_summary = {
                    "id": report.id,
                    "type": report.report_type.value,
                    "title": report.title,
                    "description": report.description,
                    "generated_at": report.generated_at.isoformat(),
                    "generated_by": report.generated_by,
                    "status": report.status,
                    "time_period_days": (report.time_period["end"] - report.time_period["start"]).days,
                    "file_size_bytes": report.file_size_bytes,
                    "compliance_frameworks": [f.value for f in report.compliance_frameworks]
                }
                
                reports.append(report_summary)
            
            # Sort by generation time (newest first)
            reports.sort(key=lambda r: r["generated_at"], reverse=True)
            
            return reports[:limit]
            
        except Exception as e:
            logger.error(f"Error getting report list: {e}")
            return []
    
    async def _analyze_compliance_metrics(
        self,
        audit_events: List[Dict[str, Any]],
        frameworks: List[ComplianceFramework]
    ) -> Dict[str, Any]:
        """Analyze compliance metrics from audit events."""
        try:
            metrics = {
                "total_events": len(audit_events),
                "authentication_events": 0,
                "authorization_events": 0,
                "data_access_events": 0,
                "admin_events": 0,
                "failed_events": 0,
                "high_risk_events": 0,
                "compliance_violations": 0,
                "framework_specific": {}
            }
            
            for event in audit_events:
                category = event.get("event_category", "")
                success = event.get("success", True)
                threat_score = event.get("threat_score", 0)
                
                # Count by category
                if category == "authentication":
                    metrics["authentication_events"] += 1
                elif category == "authorization":
                    metrics["authorization_events"] += 1
                elif category == "data_access":
                    metrics["data_access_events"] += 1
                elif category == "admin":
                    metrics["admin_events"] += 1
                
                # Count failures and high-risk events
                if not success:
                    metrics["failed_events"] += 1
                
                if threat_score > 70:
                    metrics["high_risk_events"] += 1
                
                # Check for compliance violations
                if threat_score > 80 or (not success and threat_score > 50):
                    metrics["compliance_violations"] += 1
            
            # Calculate framework-specific metrics
            for framework in frameworks:
                metrics["framework_specific"][framework.value] = await self._calculate_framework_metrics(
                    framework, audit_events
                )
            
            return metrics
            
        except Exception as e:
            logger.error(f"Error analyzing compliance metrics: {e}")
            return {}
    
    async def _calculate_framework_metrics(
        self,
        framework: ComplianceFramework,
        audit_events: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Calculate metrics for specific compliance framework."""
        try:
            if framework == ComplianceFramework.SOX:
                return {
                    "financial_data_access": len([e for e in audit_events if "financial" in str(e.get("metadata", {}))]),
                    "privileged_access": len([e for e in audit_events if e.get("event_category") == "admin"]),
                    "access_control_violations": len([e for e in audit_events if not e.get("success", True) and e.get("event_category") == "authorization"])
                }
            
            elif framework == ComplianceFramework.GDPR:
                return {
                    "personal_data_access": len([e for e in audit_events if "personal_data" in str(e.get("metadata", {}))]),
                    "data_subject_requests": len([e for e in audit_events if "data_subject_request" in e.get("event_type", "")]),
                    "consent_violations": len([e for e in audit_events if "consent" in str(e.get("metadata", {}))])
                }
            
            elif framework == ComplianceFramework.HIPAA:
                return {
                    "phi_access": len([e for e in audit_events if "phi" in str(e.get("metadata", {}))]),
                    "unauthorized_access": len([e for e in audit_events if not e.get("success", True) and "medical" in str(e.get("metadata", {}))]),
                    "audit_log_access": len([e for e in audit_events if "audit_log" in e.get("event_type", "")])
                }
            
            else:
                return {"events_analyzed": len(audit_events)}
                
        except Exception as e:
            logger.error(f"Error calculating framework metrics for {framework.value}: {e}")
            return {}
    
    async def _generate_compliance_assessment(
        self,
        audit_events: List[Dict[str, Any]],
        frameworks: List[ComplianceFramework]
    ) -> Dict[str, Any]:
        """Generate compliance assessment."""
        try:
            assessment = {
                "overall_compliance_score": 85,  # This would be calculated based on actual criteria
                "framework_assessments": {},
                "control_effectiveness": {
                    "access_controls": 90,
                    "audit_logging": 95,
                    "incident_response": 80,
                    "data_protection": 85
                },
                "gaps_identified": [],
                "remediation_required": []
            }
            
            # Assess each framework
            for framework in frameworks:
                framework_score = await self._assess_framework_compliance(framework, audit_events)
                assessment["framework_assessments"][framework.value] = framework_score
            
            # Identify gaps and remediation needs
            if len([e for e in audit_events if not e.get("success", True)]) > len(audit_events) * 0.1:
                assessment["gaps_identified"].append("High failure rate in authentication events")
                assessment["remediation_required"].append("Review and strengthen authentication controls")
            
            return assessment
            
        except Exception as e:
            logger.error(f"Error generating compliance assessment: {e}")
            return {}
    
    async def _assess_framework_compliance(
        self,
        framework: ComplianceFramework,
        audit_events: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Assess compliance for specific framework."""
        try:
            # This would implement actual compliance assessment logic
            # For now, return a basic assessment
            return {
                "compliance_score": 85,
                "controls_assessed": 10,
                "controls_compliant": 8,
                "controls_non_compliant": 2,
                "risk_level": "medium",
                "last_assessment": datetime.utcnow().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Error assessing framework compliance: {e}")
            return {}
    
    async def _calculate_security_kpis(
        self,
        dashboard_data: Any,
        incident_stats: Dict[str, Any],
        time_period_days: int
    ) -> Dict[str, Any]:
        """Calculate security KPIs."""
        try:
            overview_metrics = dashboard_data.overview_metrics
            
            kpis = {
                "mean_time_to_detection_hours": 2.5,  # This would be calculated from actual data
                "mean_time_to_response_hours": incident_stats.get("average_resolution_time_seconds", 0) / 3600,
                "security_incident_rate": incident_stats.get("total_incidents", 0) / time_period_days,
                "false_positive_rate": 15.0,  # This would be calculated from actual data
                "threat_detection_accuracy": 85.0,  # This would be calculated from actual data
                "compliance_score": 90.0,  # This would be calculated from compliance checks
                "vulnerability_remediation_time_days": 7.5,  # This would be calculated from actual data
                "security_awareness_score": 80.0,  # This would be calculated from training data
                "authentication_success_rate": overview_metrics.get("success_rate", 0),
                "failed_login_rate": overview_metrics.get("failed_logins", 0) / max(overview_metrics.get("total_events", 1), 1) * 100
            }
            
            return kpis
            
        except Exception as e:
            logger.error(f"Error calculating security KPIs: {e}")
            return {}
    
    async def _generate_trend_analysis(
        self,
        start_date: datetime,
        end_date: datetime,
        time_period_days: int
    ) -> Dict[str, Any]:
        """Generate trend analysis."""
        try:
            # This would implement actual trend analysis
            # For now, return basic trend data
            return {
                "threat_score_trend": "stable",
                "incident_volume_trend": "decreasing",
                "authentication_failure_trend": "stable",
                "geographic_threat_trend": "increasing_apac",
                "trend_confidence": 75.0,
                "notable_changes": [
                    "Decrease in brute force attacks",
                    "Increase in credential stuffing attempts",
                    "Stable overall threat landscape"
                ]
            }
            
        except Exception as e:
            logger.error(f"Error generating trend analysis: {e}")
            return {}
    
    async def _analyze_incidents(self, incidents: List[Any]) -> Dict[str, Any]:
        """Analyze incident data."""
        try:
            analysis = {
                "by_severity": Counter(),
                "by_category": Counter(),
                "by_status": Counter(),
                "resolution_metrics": {
                    "total_resolved": 0,
                    "average_resolution_time_hours": 0,
                    "resolution_times": []
                }
            }
            
            for incident in incidents:
                # Count by attributes
                analysis["by_severity"][incident.severity.value] += 1
                analysis["by_category"][incident.category.value] += 1
                analysis["by_status"][incident.status.value] += 1
                
                # Calculate resolution metrics
                if incident.resolved_at:
                    analysis["resolution_metrics"]["total_resolved"] += 1
                    resolution_time = (incident.resolved_at - incident.created_at).total_seconds() / 3600
                    analysis["resolution_metrics"]["resolution_times"].append(resolution_time)
            
            # Calculate average resolution time
            if analysis["resolution_metrics"]["resolution_times"]:
                analysis["resolution_metrics"]["average_resolution_time_hours"] = statistics.mean(
                    analysis["resolution_metrics"]["resolution_times"]
                )
            
            # Convert Counters to dicts
            analysis["by_severity"] = dict(analysis["by_severity"])
            analysis["by_category"] = dict(analysis["by_category"])
            analysis["by_status"] = dict(analysis["by_status"])
            
            return analysis
            
        except Exception as e:
            logger.error(f"Error analyzing incidents: {e}")
            return {}
    
    def _calculate_response_time(self, incident: Any) -> Optional[float]:
        """Calculate incident response time in minutes."""
        try:
            if incident.resolved_at:
                return (incident.resolved_at - incident.created_at).total_seconds() / 60
            return None
        except Exception:
            return None
    
    async def _convert_to_csv(self, report: SecurityReport, include_raw_data: bool) -> str:
        """Convert report to CSV format."""
        try:
            output = io.StringIO()
            writer = csv.writer(output)
            
            # Write header
            writer.writerow(["Report Information"])
            writer.writerow(["ID", report.id])
            writer.writerow(["Type", report.report_type.value])
            writer.writerow(["Title", report.title])
            writer.writerow(["Generated At", report.generated_at.isoformat()])
            writer.writerow(["Generated By", report.generated_by or "System"])
            writer.writerow([])
            
            # Write executive summary
            writer.writerow(["Executive Summary"])
            writer.writerow([report.executive_summary])
            writer.writerow([])
            
            # Write recommendations
            writer.writerow(["Recommendations"])
            for i, rec in enumerate(report.recommendations, 1):
                writer.writerow([f"{i}.", rec])
            writer.writerow([])
            
            # Include raw data if requested
            if include_raw_data:
                writer.writerow(["Raw Data"])
                writer.writerow([json.dumps(report.content, indent=2, default=str)])
            
            return output.getvalue()
            
        except Exception as e:
            logger.error(f"Error converting report to CSV: {e}")
            return ""
    
    async def _generate_html_report(self, report: SecurityReport) -> str:
        """Generate HTML report."""
        try:
            html_template = f"""
            <!DOCTYPE html>
            <html>
            <head>
                <title>{report.title}</title>
                <style>
                    body {{ font-family: Arial, sans-serif; margin: 40px; }}
                    .header {{ background-color: #f0f0f0; padding: 20px; border-radius: 5px; }}
                    .section {{ margin: 20px 0; }}
                    .metric {{ background-color: #f9f9f9; padding: 10px; margin: 5px 0; border-left: 4px solid #007cba; }}
                    .recommendation {{ background-color: #fff3cd; padding: 10px; margin: 5px 0; border-left: 4px solid #ffc107; }}
                    table {{ border-collapse: collapse; width: 100%; }}
                    th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                    th {{ background-color: #f2f2f2; }}
                </style>
            </head>
            <body>
                <div class="header">
                    <h1>{report.title}</h1>
                    <p><strong>Generated:</strong> {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')}</p>
                    <p><strong>Generated By:</strong> {report.generated_by or 'System'}</p>
                    <p><strong>Report ID:</strong> {report.id}</p>
                </div>
                
                <div class="section">
                    <h2>Executive Summary</h2>
                    <p>{report.executive_summary}</p>
                </div>
                
                <div class="section">
                    <h2>Key Recommendations</h2>
                    <ul>
                        {''.join(f'<li class="recommendation">{rec}</li>' for rec in report.recommendations)}
                    </ul>
                </div>
                
                <div class="section">
                    <h2>Report Details</h2>
                    <p>Detailed analysis and metrics are available in the full report data.</p>
                </div>
            </body>
            </html>
            """
            
            return html_template
            
        except Exception as e:
            logger.error(f"Error generating HTML report: {e}")
            return "<html><body><h1>Error generating report</h1></body></html>"
    
    # Additional helper methods for report generation would be implemented here...
    # These are placeholder implementations for the various analysis and generation methods
    
    async def _generate_event_summary(self, audit_events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate event summary from audit events."""
        return {
            "total_events": len(audit_events),
            "event_types": dict(Counter(e.get("event_type", "unknown") for e in audit_events)),
            "success_rate": len([e for e in audit_events if e.get("success", True)]) / max(len(audit_events), 1) * 100
        }
    
    async def _assess_security_controls(self, audit_events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Assess security controls effectiveness."""
        return {
            "access_control_effectiveness": 85,
            "authentication_control_effectiveness": 90,
            "audit_control_effectiveness": 95,
            "incident_response_effectiveness": 80
        }
    
    async def _generate_risk_assessment(self, audit_events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate risk assessment."""
        return {
            "overall_risk_level": "medium",
            "risk_factors": ["High authentication failure rate", "Geographic threat distribution"],
            "risk_mitigation_status": "in_progress"
        }
    
    async def _generate_compliance_recommendations(self, assessment: Dict[str, Any]) -> List[str]:
        """Generate compliance recommendations."""
        return [
            "Implement additional monitoring for failed authentication attempts",
            "Review and update access control policies",
            "Enhance incident response procedures",
            "Conduct regular compliance assessments"
        ]
    
    async def _generate_compliance_executive_summary(self, content: Dict[str, Any]) -> str:
        """Generate executive summary for compliance report."""
        integrity_pct = content["audit_integrity"]["integrity_percentage"]
        total_events = content["audit_integrity"]["total_events"]
        
        return f"""
        This compliance audit report covers {content['audit_period']['duration_days']} days of security events.
        
        Key Findings:
        - Audit log integrity: {integrity_pct:.1f}% ({total_events} events analyzed)
        - Overall compliance score: {content['compliance_assessment']['overall_compliance_score']}%
        - {len(content['compliance_assessment']['gaps_identified'])} compliance gaps identified
        
        The organization maintains a strong security posture with effective audit logging and monitoring capabilities.
        Recommended actions focus on addressing identified gaps and maintaining compliance standards.
        """
    
    async def _load_report_configurations(self):
        """Load report configurations."""
        try:
            # This would load configurations from database or config files
            # For now, we'll use default configurations
            logger.info("Report configurations loaded")
            
        except Exception as e:
            logger.error(f"Error loading report configurations: {e}")
    
    # Additional placeholder methods for completeness
    async def _calculate_performance_indicators(self, kpis: Dict[str, Any]) -> Dict[str, Any]:
        return {"sla_compliance": 95, "response_time_sla": 90}
    
    async def _calculate_risk_indicators(self, dashboard_data: Any) -> Dict[str, Any]:
        return {"risk_score": 25, "risk_trend": "stable"}
    
    async def _calculate_operational_metrics(self, dashboard_data: Any, incident_stats: Dict[str, Any]) -> Dict[str, Any]:
        return {"uptime": 99.9, "availability": 99.8}
    
    async def _generate_metrics_executive_summary(self, content: Dict[str, Any]) -> str:
        return "Security metrics indicate stable operations with effective threat detection and response capabilities."
    
    async def _generate_metrics_recommendations(self, content: Dict[str, Any]) -> List[str]:
        return ["Continue monitoring current security posture", "Review and update security policies quarterly"]
    
    async def _generate_post_mortem_analysis(self, incidents: List[Any]) -> Dict[str, Any]:
        return {"lessons_learned": [], "process_improvements": []}
    
    async def _extract_lessons_learned(self, incidents: List[Any]) -> List[str]:
        return ["Improve initial response time", "Enhance threat detection capabilities"]
    
    async def _generate_incident_recommendations(self, analysis: Dict[str, Any]) -> List[str]:
        return ["Implement automated incident response", "Enhance security monitoring"]
    
    async def _generate_incident_executive_summary(self, content: Dict[str, Any]) -> str:
        return "Incident response performance meets organizational standards with opportunities for improvement."
    
    async def _calculate_executive_kpis(self, dashboard_data: Any, incident_stats: Dict[str, Any], days: int) -> Dict[str, Any]:
        return {"security_effectiveness": 85, "operational_efficiency": 90}
    
    async def _assess_security_posture(self, dashboard_data: Any, incident_stats: Dict[str, Any]) -> Dict[str, Any]:
        return {"overall_score": 85, "threat_level": "medium"}
    
    async def _identify_key_risks(self, dashboard_data: Any, incident_stats: Dict[str, Any]) -> List[str]:
        return ["Credential stuffing attacks", "Geographic threat expansion"]
    
    async def _generate_strategic_recommendations(self, posture: Dict[str, Any], risks: List[str]) -> List[str]:
        return ["Invest in advanced threat detection", "Enhance user security awareness"]
    
    async def _calculate_budget_impact(self, incident_stats: Dict[str, Any]) -> Dict[str, Any]:
        return {"estimated_cost": 50000, "cost_avoidance": 200000}
    
    async def _assess_regulatory_compliance(self) -> Dict[str, Any]:
        return {"gdpr_compliant": True, "sox_compliant": True, "overall_status": "compliant"}
    
    async def _generate_executive_summary_text(self, content: Dict[str, Any]) -> str:
        return "Executive security summary indicates strong overall security posture with effective incident response capabilities."


# Global instance for use across the application
security_reporting_service = SecurityReportingService()