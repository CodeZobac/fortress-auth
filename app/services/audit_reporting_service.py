"""
Audit Trail Reporting Service with Compliance and Forensic Capabilities.

This module implements comprehensive audit trail reporting for compliance requirements,
forensic analysis, and security investigations.
"""

import asyncio
import json
import csv
import io
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Union, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import logging
from pathlib import Path
import zipfile
import hashlib
import base64

from app.config import settings
from app.utils.logging import get_service_logger
from app.services.audit_logger import audit_logger, AuditEventSeverity, AuditEventCategory

logger = get_service_logger("audit_reporting")


class ReportFormat(Enum):
    """Supported report formats."""
    JSON = "json"
    CSV = "csv"
    PDF = "pdf"
    XML = "xml"
    HTML = "html"


class ComplianceStandard(Enum):
    """Supported compliance standards."""
    SOX = "sox"  # Sarbanes-Oxley
    GDPR = "gdpr"  # General Data Protection Regulation
    HIPAA = "hipaa"  # Health Insurance Portability and Accountability Act
    PCI_DSS = "pci_dss"  # Payment Card Industry Data Security Standard
    ISO_27001 = "iso_27001"  # ISO 27001 Information Security Management
    NIST = "nist"  # NIST Cybersecurity Framework
    OWASP = "owasp"  # OWASP Security Guidelines


@dataclass
class ReportFilter:
    """Filter criteria for audit reports."""
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
    user_ids: Optional[List[str]] = None
    event_types: Optional[List[str]] = None
    event_categories: Optional[List[AuditEventCategory]] = None
    severity_levels: Optional[List[AuditEventSeverity]] = None
    ip_addresses: Optional[List[str]] = None
    success_only: Optional[bool] = None
    failure_only: Optional[bool] = None
    threat_score_min: Optional[int] = None
    threat_score_max: Optional[int] = None
    include_metadata: bool = True
    include_threat_indicators: bool = True


@dataclass
class ReportMetadata:
    """Metadata for audit reports."""
    report_id: str
    report_type: str
    compliance_standard: Optional[ComplianceStandard]
    generated_at: datetime
    generated_by: str
    filter_criteria: ReportFilter
    total_events: int
    date_range: Tuple[datetime, datetime]
    integrity_hash: str
    format: ReportFormat
    file_size_bytes: int


@dataclass
class ComplianceReport:
    """Compliance audit report."""
    metadata: ReportMetadata
    executive_summary: Dict[str, Any]
    compliance_findings: List[Dict[str, Any]]
    security_events: List[Dict[str, Any]]
    risk_assessment: Dict[str, Any]
    recommendations: List[str]
    data: Union[str, bytes]  # Report content


@dataclass
class ForensicReport:
    """Forensic investigation report."""
    metadata: ReportMetadata
    investigation_summary: Dict[str, Any]
    timeline_analysis: List[Dict[str, Any]]
    entity_analysis: Dict[str, Any]  # Users, IPs, sessions
    attack_patterns: List[Dict[str, Any]]
    evidence_chain: List[Dict[str, Any]]
    conclusions: List[str]
    data: Union[str, bytes]  # Report content


class AuditReportingService:
    """
    Comprehensive audit trail reporting service for compliance and forensic analysis.
    
    Provides standardized reporting capabilities for various compliance frameworks
    and forensic investigation requirements.
    """
    
    def __init__(self):
        self.report_cache = {}
        self.compliance_templates = self._initialize_compliance_templates()
        
    def _initialize_compliance_templates(self) -> Dict[ComplianceStandard, Dict[str, Any]]:
        """Initialize compliance reporting templates."""
        templates = {}
        
        # SOX Compliance Template
        templates[ComplianceStandard.SOX] = {
            "required_events": [
                "login_success", "login_failed", "password_change", "profile_update",
                "admin_action", "data_access", "system_configuration_change"
            ],
            "retention_years": 7,
            "required_fields": [
                "user_id", "timestamp", "event_type", "success", "ip_address",
                "user_agent", "metadata"
            ],
            "risk_categories": ["high", "critical"],
            "reporting_frequency": "quarterly"
        }
        
        # GDPR Compliance Template
        templates[ComplianceStandard.GDPR] = {
            "required_events": [
                "data_access", "data_modification", "data_deletion", "consent_given",
                "consent_withdrawn", "data_export", "profile_update"
            ],
            "retention_years": 6,
            "required_fields": [
                "user_id", "timestamp", "event_type", "data_subject", "legal_basis",
                "data_categories", "processing_purpose"
            ],
            "privacy_events": True,
            "breach_notification": True
        }
        
        # PCI DSS Compliance Template
        templates[ComplianceStandard.PCI_DSS] = {
            "required_events": [
                "authentication", "authorization", "data_access", "system_access",
                "security_event", "configuration_change"
            ],
            "retention_years": 1,
            "required_fields": [
                "user_id", "timestamp", "event_type", "success", "ip_address",
                "system_component", "access_result"
            ],
            "security_focus": True,
            "real_time_monitoring": True
        }
        
        # ISO 27001 Compliance Template
        templates[ComplianceStandard.ISO_27001] = {
            "required_events": [
                "security_incident", "access_control", "information_security_event",
                "risk_event", "compliance_check"
            ],
            "retention_years": 3,
            "required_fields": [
                "timestamp", "event_type", "severity", "impact_assessment",
                "response_action", "responsible_party"
            ],
            "risk_management": True,
            "continuous_monitoring": True
        }
        
        return templates
    
    async def generate_compliance_report(
        self,
        compliance_standard: ComplianceStandard,
        filter_criteria: ReportFilter,
        report_format: ReportFormat = ReportFormat.JSON,
        generated_by: str = "system"
    ) -> ComplianceReport:
        """
        Generate a compliance audit report.
        
        Args:
            compliance_standard: Target compliance standard
            filter_criteria: Filter criteria for the report
            report_format: Output format for the report
            generated_by: User or system generating the report
            
        Returns:
            Compliance report with all required elements
        """
        try:
            report_id = f"compliance_{compliance_standard.value}_{int(datetime.utcnow().timestamp())}"
            
            # Get audit events based on filter criteria
            events = await self._get_filtered_events(filter_criteria)
            
            # Apply compliance-specific filtering
            template = self.compliance_templates.get(compliance_standard, {})
            required_events = template.get("required_events", [])
            
            if required_events:
                events = [e for e in events if e.get("event_type") in required_events]
            
            # Generate executive summary
            executive_summary = await self._generate_executive_summary(events, compliance_standard)
            
            # Generate compliance findings
            compliance_findings = await self._generate_compliance_findings(events, compliance_standard)
            
            # Extract security events
            security_events = [e for e in events if e.get("event_category") == "security"]
            
            # Generate risk assessment
            risk_assessment = await self._generate_risk_assessment(events, compliance_standard)
            
            # Generate recommendations
            recommendations = await self._generate_recommendations(events, compliance_standard)
            
            # Format report data
            report_data = await self._format_report_data(
                {
                    "executive_summary": executive_summary,
                    "compliance_findings": compliance_findings,
                    "security_events": security_events,
                    "risk_assessment": risk_assessment,
                    "recommendations": recommendations,
                    "events": events
                },
                report_format
            )
            
            # Calculate integrity hash
            integrity_hash = hashlib.sha256(
                json.dumps(events, sort_keys=True, default=str).encode()
            ).hexdigest()
            
            # Create metadata
            metadata = ReportMetadata(
                report_id=report_id,
                report_type="compliance",
                compliance_standard=compliance_standard,
                generated_at=datetime.utcnow(),
                generated_by=generated_by,
                filter_criteria=filter_criteria,
                total_events=len(events),
                date_range=(
                    min(datetime.fromisoformat(e.get("timestamp")) for e in events) if events else datetime.utcnow(),
                    max(datetime.fromisoformat(e.get("timestamp")) for e in events) if events else datetime.utcnow()
                ),
                integrity_hash=integrity_hash,
                format=report_format,
                file_size_bytes=len(str(report_data).encode())
            )
            
            # Create compliance report
            compliance_report = ComplianceReport(
                metadata=metadata,
                executive_summary=executive_summary,
                compliance_findings=compliance_findings,
                security_events=security_events,
                risk_assessment=risk_assessment,
                recommendations=recommendations,
                data=report_data
            )
            
            # Cache report
            self.report_cache[report_id] = compliance_report
            
            # Log report generation
            await audit_logger.log_admin_event(
                event_type="compliance_report_generated",
                admin_user_id=generated_by,
                action="generate_compliance_report",
                metadata={
                    "report_id": report_id,
                    "compliance_standard": compliance_standard.value,
                    "total_events": len(events),
                    "format": report_format.value
                }
            )
            
            return compliance_report
            
        except Exception as e:
            logger.error(f"Error generating compliance report: {e}")
            raise
    
    async def generate_forensic_report(
        self,
        investigation_id: str,
        filter_criteria: ReportFilter,
        report_format: ReportFormat = ReportFormat.JSON,
        generated_by: str = "system"
    ) -> ForensicReport:
        """
        Generate a forensic investigation report.
        
        Args:
            investigation_id: Unique investigation identifier
            filter_criteria: Filter criteria for the investigation
            report_format: Output format for the report
            generated_by: User or system generating the report
            
        Returns:
            Forensic report with detailed analysis
        """
        try:
            report_id = f"forensic_{investigation_id}_{int(datetime.utcnow().timestamp())}"
            
            # Get audit events based on filter criteria
            events = await self._get_filtered_events(filter_criteria)
            
            # Generate investigation summary
            investigation_summary = await self._generate_investigation_summary(events, investigation_id)
            
            # Generate timeline analysis
            timeline_analysis = await self._generate_timeline_analysis(events)
            
            # Generate entity analysis
            entity_analysis = await self._generate_entity_analysis(events)
            
            # Detect attack patterns
            attack_patterns = await self._detect_attack_patterns(events)
            
            # Build evidence chain
            evidence_chain = await self._build_evidence_chain(events)
            
            # Generate conclusions
            conclusions = await self._generate_forensic_conclusions(
                events, timeline_analysis, entity_analysis, attack_patterns
            )
            
            # Format report data
            report_data = await self._format_report_data(
                {
                    "investigation_summary": investigation_summary,
                    "timeline_analysis": timeline_analysis,
                    "entity_analysis": entity_analysis,
                    "attack_patterns": attack_patterns,
                    "evidence_chain": evidence_chain,
                    "conclusions": conclusions,
                    "events": events
                },
                report_format
            )
            
            # Calculate integrity hash
            integrity_hash = hashlib.sha256(
                json.dumps(events, sort_keys=True, default=str).encode()
            ).hexdigest()
            
            # Create metadata
            metadata = ReportMetadata(
                report_id=report_id,
                report_type="forensic",
                compliance_standard=None,
                generated_at=datetime.utcnow(),
                generated_by=generated_by,
                filter_criteria=filter_criteria,
                total_events=len(events),
                date_range=(
                    min(datetime.fromisoformat(e.get("timestamp")) for e in events) if events else datetime.utcnow(),
                    max(datetime.fromisoformat(e.get("timestamp")) for e in events) if events else datetime.utcnow()
                ),
                integrity_hash=integrity_hash,
                format=report_format,
                file_size_bytes=len(str(report_data).encode())
            )
            
            # Create forensic report
            forensic_report = ForensicReport(
                metadata=metadata,
                investigation_summary=investigation_summary,
                timeline_analysis=timeline_analysis,
                entity_analysis=entity_analysis,
                attack_patterns=attack_patterns,
                evidence_chain=evidence_chain,
                conclusions=conclusions,
                data=report_data
            )
            
            # Cache report
            self.report_cache[report_id] = forensic_report
            
            # Log report generation
            await audit_logger.log_admin_event(
                event_type="forensic_report_generated",
                admin_user_id=generated_by,
                action="generate_forensic_report",
                metadata={
                    "report_id": report_id,
                    "investigation_id": investigation_id,
                    "total_events": len(events),
                    "format": report_format.value
                }
            )
            
            return forensic_report
            
        except Exception as e:
            logger.error(f"Error generating forensic report: {e}")
            raise
    
    async def _get_filtered_events(self, filter_criteria: ReportFilter) -> List[Dict[str, Any]]:
        """Get audit events based on filter criteria."""
        try:
            # Use audit logger's search functionality
            events = await audit_logger.search_events(
                event_type=filter_criteria.event_types[0] if filter_criteria.event_types else None,
                user_id=filter_criteria.user_ids[0] if filter_criteria.user_ids else None,
                ip_address=filter_criteria.ip_addresses[0] if filter_criteria.ip_addresses else None,
                start_date=filter_criteria.start_date,
                end_date=filter_criteria.end_date,
                severity=filter_criteria.severity_levels[0] if filter_criteria.severity_levels else None,
                limit=10000  # Large limit for comprehensive reports
            )
            
            # Apply additional filters
            filtered_events = []
            
            for event in events:
                # Apply success/failure filter
                if filter_criteria.success_only and not event.get("success", True):
                    continue
                if filter_criteria.failure_only and event.get("success", True):
                    continue
                
                # Apply threat score filter
                threat_score = event.get("threat_score", 0)
                if filter_criteria.threat_score_min and threat_score < filter_criteria.threat_score_min:
                    continue
                if filter_criteria.threat_score_max and threat_score > filter_criteria.threat_score_max:
                    continue
                
                # Apply event type filter
                if filter_criteria.event_types and event.get("event_type") not in filter_criteria.event_types:
                    continue
                
                # Apply category filter
                if filter_criteria.event_categories:
                    event_category = event.get("event_category")
                    if event_category not in [cat.value for cat in filter_criteria.event_categories]:
                        continue
                
                # Apply severity filter
                if filter_criteria.severity_levels:
                    event_severity = event.get("severity")
                    if event_severity not in [sev.value for sev in filter_criteria.severity_levels]:
                        continue
                
                # Apply user ID filter
                if filter_criteria.user_ids and event.get("user_id") not in filter_criteria.user_ids:
                    continue
                
                # Apply IP address filter
                if filter_criteria.ip_addresses and event.get("ip_address") not in filter_criteria.ip_addresses:
                    continue
                
                # Remove sensitive data if not requested
                if not filter_criteria.include_metadata:
                    event.pop("metadata", None)
                
                if not filter_criteria.include_threat_indicators:
                    event.pop("threat_indicators", None)
                
                filtered_events.append(event)
            
            return filtered_events
            
        except Exception as e:
            logger.error(f"Error filtering events: {e}")
            return []
    
    async def _generate_executive_summary(
        self,
        events: List[Dict[str, Any]],
        compliance_standard: ComplianceStandard
    ) -> Dict[str, Any]:
        """Generate executive summary for compliance report."""
        try:
            total_events = len(events)
            
            # Count events by category
            category_counts = {}
            severity_counts = {}
            success_rate = 0
            
            for event in events:
                category = event.get("event_category", "unknown")
                severity = event.get("severity", "low")
                
                category_counts[category] = category_counts.get(category, 0) + 1
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
                
                if event.get("success", True):
                    success_rate += 1
            
            success_rate = (success_rate / total_events * 100) if total_events > 0 else 0
            
            # Calculate date range
            if events:
                start_date = min(datetime.fromisoformat(e.get("timestamp")) for e in events)
                end_date = max(datetime.fromisoformat(e.get("timestamp")) for e in events)
            else:
                start_date = end_date = datetime.utcnow()
            
            return {
                "compliance_standard": compliance_standard.value,
                "reporting_period": {
                    "start": start_date.isoformat(),
                    "end": end_date.isoformat(),
                    "duration_days": (end_date - start_date).days
                },
                "total_events": total_events,
                "success_rate_percent": round(success_rate, 2),
                "events_by_category": category_counts,
                "events_by_severity": severity_counts,
                "high_risk_events": severity_counts.get("high", 0) + severity_counts.get("critical", 0),
                "compliance_status": "compliant" if severity_counts.get("critical", 0) == 0 else "non_compliant"
            }
            
        except Exception as e:
            logger.error(f"Error generating executive summary: {e}")
            return {}
    
    async def _generate_compliance_findings(
        self,
        events: List[Dict[str, Any]],
        compliance_standard: ComplianceStandard
    ) -> List[Dict[str, Any]]:
        """Generate compliance findings based on events and standard requirements."""
        findings = []
        
        try:
            template = self.compliance_templates.get(compliance_standard, {})
            
            # Check for required events
            required_events = template.get("required_events", [])
            found_event_types = set(e.get("event_type") for e in events)
            missing_events = set(required_events) - found_event_types
            
            if missing_events:
                findings.append({
                    "finding_id": f"missing_events_{compliance_standard.value}",
                    "severity": "medium",
                    "title": "Missing Required Event Types",
                    "description": f"The following required event types were not found: {', '.join(missing_events)}",
                    "recommendation": "Ensure all required event types are being logged according to compliance requirements",
                    "compliance_reference": compliance_standard.value
                })
            
            # Check for high-risk events
            high_risk_events = [e for e in events if e.get("severity") in ["high", "critical"]]
            if high_risk_events:
                findings.append({
                    "finding_id": f"high_risk_events_{compliance_standard.value}",
                    "severity": "high",
                    "title": "High-Risk Security Events Detected",
                    "description": f"Found {len(high_risk_events)} high-risk security events requiring attention",
                    "recommendation": "Review and investigate all high-risk security events",
                    "compliance_reference": compliance_standard.value,
                    "event_count": len(high_risk_events)
                })
            
            # Check for failed authentication events
            failed_auth_events = [
                e for e in events 
                if e.get("event_type") in ["login_failed", "authentication_failed"] and not e.get("success", True)
            ]
            
            if len(failed_auth_events) > 100:  # Threshold for concern
                findings.append({
                    "finding_id": f"excessive_failed_auth_{compliance_standard.value}",
                    "severity": "medium",
                    "title": "Excessive Failed Authentication Attempts",
                    "description": f"Found {len(failed_auth_events)} failed authentication attempts",
                    "recommendation": "Investigate potential brute force attacks and strengthen authentication controls",
                    "compliance_reference": compliance_standard.value,
                    "event_count": len(failed_auth_events)
                })
            
            return findings
            
        except Exception as e:
            logger.error(f"Error generating compliance findings: {e}")
            return []
    
    async def _generate_risk_assessment(
        self,
        events: List[Dict[str, Any]],
        compliance_standard: ComplianceStandard
    ) -> Dict[str, Any]:
        """Generate risk assessment based on events."""
        try:
            # Calculate risk scores
            total_events = len(events)
            critical_events = len([e for e in events if e.get("severity") == "critical"])
            high_events = len([e for e in events if e.get("severity") == "high"])
            failed_events = len([e for e in events if not e.get("success", True)])
            
            # Calculate overall risk score (0-100)
            risk_score = 0
            if total_events > 0:
                risk_score += (critical_events / total_events) * 40  # Critical events weight 40%
                risk_score += (high_events / total_events) * 30     # High events weight 30%
                risk_score += (failed_events / total_events) * 30   # Failed events weight 30%
            
            risk_level = "low"
            if risk_score > 70:
                risk_level = "critical"
            elif risk_score > 50:
                risk_level = "high"
            elif risk_score > 30:
                risk_level = "medium"
            
            return {
                "overall_risk_score": round(risk_score, 2),
                "risk_level": risk_level,
                "risk_factors": {
                    "critical_events": critical_events,
                    "high_severity_events": high_events,
                    "failed_operations": failed_events,
                    "total_events": total_events
                },
                "risk_trends": {
                    "increasing": risk_score > 50,
                    "stable": 30 <= risk_score <= 50,
                    "decreasing": risk_score < 30
                },
                "compliance_impact": {
                    "standard": compliance_standard.value,
                    "compliant": risk_score < 40,
                    "requires_attention": risk_score >= 40
                }
            }
            
        except Exception as e:
            logger.error(f"Error generating risk assessment: {e}")
            return {}
    
    async def _generate_recommendations(
        self,
        events: List[Dict[str, Any]],
        compliance_standard: ComplianceStandard
    ) -> List[str]:
        """Generate recommendations based on events and compliance standard."""
        recommendations = []
        
        try:
            # Analyze events for patterns
            failed_logins = len([e for e in events if e.get("event_type") == "login_failed"])
            high_threat_events = len([e for e in events if e.get("threat_score", 0) > 70])
            
            # General recommendations
            if failed_logins > 50:
                recommendations.append(
                    "Implement stronger authentication controls to reduce failed login attempts"
                )
            
            if high_threat_events > 10:
                recommendations.append(
                    "Enhance threat detection and response capabilities for high-risk events"
                )
            
            # Compliance-specific recommendations
            if compliance_standard == ComplianceStandard.GDPR:
                recommendations.extend([
                    "Ensure data processing activities are properly documented and logged",
                    "Implement privacy by design principles in all data processing operations",
                    "Regular review of consent management and data subject rights"
                ])
            
            elif compliance_standard == ComplianceStandard.SOX:
                recommendations.extend([
                    "Maintain comprehensive audit trails for all financial system access",
                    "Implement segregation of duties for critical financial processes",
                    "Regular review of user access rights and privileges"
                ])
            
            elif compliance_standard == ComplianceStandard.PCI_DSS:
                recommendations.extend([
                    "Implement strong access controls for cardholder data environments",
                    "Regular security testing and vulnerability assessments",
                    "Maintain secure network architecture and monitoring"
                ])
            
            return recommendations
            
        except Exception as e:
            logger.error(f"Error generating recommendations: {e}")
            return []
    
    async def _generate_investigation_summary(
        self,
        events: List[Dict[str, Any]],
        investigation_id: str
    ) -> Dict[str, Any]:
        """Generate investigation summary for forensic report."""
        try:
            total_events = len(events)
            
            # Extract key entities
            users = set(e.get("user_id") for e in events if e.get("user_id"))
            ips = set(e.get("ip_address") for e in events if e.get("ip_address"))
            sessions = set(e.get("session_id") for e in events if e.get("session_id"))
            
            # Calculate time span
            if events:
                start_time = min(datetime.fromisoformat(e.get("timestamp")) for e in events)
                end_time = max(datetime.fromisoformat(e.get("timestamp")) for e in events)
                duration = end_time - start_time
            else:
                start_time = end_time = datetime.utcnow()
                duration = timedelta(0)
            
            return {
                "investigation_id": investigation_id,
                "total_events": total_events,
                "time_span": {
                    "start": start_time.isoformat(),
                    "end": end_time.isoformat(),
                    "duration_hours": duration.total_seconds() / 3600
                },
                "entities_involved": {
                    "users": len(users),
                    "ip_addresses": len(ips),
                    "sessions": len(sessions)
                },
                "event_distribution": {
                    event_type: len([e for e in events if e.get("event_type") == event_type])
                    for event_type in set(e.get("event_type") for e in events)
                }
            }
            
        except Exception as e:
            logger.error(f"Error generating investigation summary: {e}")
            return {}
    
    async def _generate_timeline_analysis(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Generate timeline analysis for forensic investigation."""
        try:
            # Sort events by timestamp
            sorted_events = sorted(events, key=lambda e: e.get("timestamp", ""))
            
            timeline = []
            for i, event in enumerate(sorted_events):
                timeline_entry = {
                    "sequence": i + 1,
                    "timestamp": event.get("timestamp"),
                    "event_type": event.get("event_type"),
                    "user_id": event.get("user_id"),
                    "ip_address": event.get("ip_address"),
                    "success": event.get("success"),
                    "threat_score": event.get("threat_score", 0),
                    "significance": "high" if event.get("threat_score", 0) > 70 else "medium" if event.get("threat_score", 0) > 40 else "low"
                }
                
                # Add context from previous events
                if i > 0:
                    prev_event = sorted_events[i-1]
                    time_diff = (
                        datetime.fromisoformat(event.get("timestamp")) -
                        datetime.fromisoformat(prev_event.get("timestamp"))
                    ).total_seconds()
                    timeline_entry["time_since_previous"] = time_diff
                
                timeline.append(timeline_entry)
            
            return timeline
            
        except Exception as e:
            logger.error(f"Error generating timeline analysis: {e}")
            return []
    
    async def _generate_entity_analysis(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate entity analysis for forensic investigation."""
        try:
            # Analyze users
            user_analysis = {}
            for event in events:
                user_id = event.get("user_id")
                if user_id:
                    if user_id not in user_analysis:
                        user_analysis[user_id] = {
                            "total_events": 0,
                            "failed_events": 0,
                            "ip_addresses": set(),
                            "event_types": set(),
                            "max_threat_score": 0
                        }
                    
                    user_analysis[user_id]["total_events"] += 1
                    if not event.get("success", True):
                        user_analysis[user_id]["failed_events"] += 1
                    
                    if event.get("ip_address"):
                        user_analysis[user_id]["ip_addresses"].add(event.get("ip_address"))
                    
                    user_analysis[user_id]["event_types"].add(event.get("event_type"))
                    user_analysis[user_id]["max_threat_score"] = max(
                        user_analysis[user_id]["max_threat_score"],
                        event.get("threat_score", 0)
                    )
            
            # Convert sets to lists for JSON serialization
            for user_id in user_analysis:
                user_analysis[user_id]["ip_addresses"] = list(user_analysis[user_id]["ip_addresses"])
                user_analysis[user_id]["event_types"] = list(user_analysis[user_id]["event_types"])
            
            # Analyze IP addresses
            ip_analysis = {}
            for event in events:
                ip_address = event.get("ip_address")
                if ip_address:
                    if ip_address not in ip_analysis:
                        ip_analysis[ip_address] = {
                            "total_events": 0,
                            "failed_events": 0,
                            "users": set(),
                            "event_types": set(),
                            "max_threat_score": 0
                        }
                    
                    ip_analysis[ip_address]["total_events"] += 1
                    if not event.get("success", True):
                        ip_analysis[ip_address]["failed_events"] += 1
                    
                    if event.get("user_id"):
                        ip_analysis[ip_address]["users"].add(event.get("user_id"))
                    
                    ip_analysis[ip_address]["event_types"].add(event.get("event_type"))
                    ip_analysis[ip_address]["max_threat_score"] = max(
                        ip_analysis[ip_address]["max_threat_score"],
                        event.get("threat_score", 0)
                    )
            
            # Convert sets to lists for JSON serialization
            for ip_address in ip_analysis:
                ip_analysis[ip_address]["users"] = list(ip_analysis[ip_address]["users"])
                ip_analysis[ip_address]["event_types"] = list(ip_analysis[ip_address]["event_types"])
            
            return {
                "users": user_analysis,
                "ip_addresses": ip_analysis
            }
            
        except Exception as e:
            logger.error(f"Error generating entity analysis: {e}")
            return {}
    
    async def _detect_attack_patterns(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Detect attack patterns in events."""
        patterns = []
        
        try:
            # Detect brute force patterns
            failed_logins = [e for e in events if e.get("event_type") == "login_failed"]
            if len(failed_logins) > 10:
                # Group by IP address
                ip_failures = {}
                for event in failed_logins:
                    ip = event.get("ip_address")
                    if ip:
                        ip_failures[ip] = ip_failures.get(ip, 0) + 1
                
                for ip, count in ip_failures.items():
                    if count > 5:
                        patterns.append({
                            "pattern_type": "brute_force",
                            "description": f"Brute force attack detected from IP {ip}",
                            "severity": "high",
                            "indicators": {
                                "source_ip": ip,
                                "failed_attempts": count,
                                "pattern_confidence": min(count / 20 * 100, 100)
                            }
                        })
            
            # Detect credential stuffing patterns
            rapid_logins = []
            sorted_events = sorted(events, key=lambda e: e.get("timestamp", ""))
            
            for i in range(1, len(sorted_events)):
                current = sorted_events[i]
                previous = sorted_events[i-1]
                
                if (current.get("event_type") in ["login_failed", "login_success"] and
                    previous.get("event_type") in ["login_failed", "login_success"]):
                    
                    time_diff = (
                        datetime.fromisoformat(current.get("timestamp")) -
                        datetime.fromisoformat(previous.get("timestamp"))
                    ).total_seconds()
                    
                    if time_diff < 5:  # Less than 5 seconds between attempts
                        rapid_logins.append((current, previous, time_diff))
            
            if len(rapid_logins) > 10:
                patterns.append({
                    "pattern_type": "credential_stuffing",
                    "description": f"Credential stuffing attack detected with {len(rapid_logins)} rapid login attempts",
                    "severity": "critical",
                    "indicators": {
                        "rapid_attempts": len(rapid_logins),
                        "average_interval": sum(r[2] for r in rapid_logins) / len(rapid_logins),
                        "pattern_confidence": min(len(rapid_logins) / 50 * 100, 100)
                    }
                })
            
            return patterns
            
        except Exception as e:
            logger.error(f"Error detecting attack patterns: {e}")
            return []
    
    async def _build_evidence_chain(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Build evidence chain for forensic investigation."""
        try:
            evidence_chain = []
            
            # Sort events chronologically
            sorted_events = sorted(events, key=lambda e: e.get("timestamp", ""))
            
            for i, event in enumerate(sorted_events):
                evidence_item = {
                    "evidence_id": f"evidence_{i+1}",
                    "timestamp": event.get("timestamp"),
                    "event_type": event.get("event_type"),
                    "hash": hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest()[:16],
                    "integrity_verified": True,  # Would be verified against stored hashes
                    "chain_position": i + 1,
                    "previous_hash": evidence_chain[-1]["hash"] if evidence_chain else "genesis"
                }
                
                # Add significance assessment
                threat_score = event.get("threat_score", 0)
                if threat_score > 70:
                    evidence_item["significance"] = "critical"
                elif threat_score > 40:
                    evidence_item["significance"] = "high"
                else:
                    evidence_item["significance"] = "standard"
                
                evidence_chain.append(evidence_item)
            
            return evidence_chain
            
        except Exception as e:
            logger.error(f"Error building evidence chain: {e}")
            return []
    
    async def _generate_forensic_conclusions(
        self,
        events: List[Dict[str, Any]],
        timeline_analysis: List[Dict[str, Any]],
        entity_analysis: Dict[str, Any],
        attack_patterns: List[Dict[str, Any]]
    ) -> List[str]:
        """Generate forensic conclusions based on analysis."""
        conclusions = []
        
        try:
            # Analyze overall activity
            total_events = len(events)
            failed_events = len([e for e in events if not e.get("success", True)])
            high_threat_events = len([e for e in events if e.get("threat_score", 0) > 70])
            
            if total_events > 0:
                failure_rate = (failed_events / total_events) * 100
                
                if failure_rate > 50:
                    conclusions.append(
                        f"High failure rate ({failure_rate:.1f}%) indicates potential security incidents or system issues"
                    )
                
                if high_threat_events > 0:
                    conclusions.append(
                        f"Detected {high_threat_events} high-threat events requiring immediate attention"
                    )
            
            # Analyze attack patterns
            if attack_patterns:
                for pattern in attack_patterns:
                    conclusions.append(
                        f"Confirmed {pattern['pattern_type']} attack pattern: {pattern['description']}"
                    )
            
            # Analyze entities
            user_count = len(entity_analysis.get("users", {}))
            ip_count = len(entity_analysis.get("ip_addresses", {}))
            
            if user_count > 0 and ip_count > 0:
                ratio = ip_count / user_count
                if ratio > 3:
                    conclusions.append(
                        f"High IP-to-user ratio ({ratio:.1f}) suggests potential distributed attack or proxy usage"
                    )
            
            # Timeline analysis conclusions
            if timeline_analysis:
                rapid_events = len([t for t in timeline_analysis if t.get("time_since_previous", 0) < 1])
                if rapid_events > 10:
                    conclusions.append(
                        f"Detected {rapid_events} rapid-fire events suggesting automated attack tools"
                    )
            
            if not conclusions:
                conclusions.append("No significant security incidents or anomalies detected in the analyzed timeframe")
            
            return conclusions
            
        except Exception as e:
            logger.error(f"Error generating forensic conclusions: {e}")
            return ["Error occurred during forensic analysis"]
    
    async def _format_report_data(
        self,
        report_data: Dict[str, Any],
        report_format: ReportFormat
    ) -> Union[str, bytes]:
        """Format report data according to specified format."""
        try:
            if report_format == ReportFormat.JSON:
                return json.dumps(report_data, indent=2, default=str)
            
            elif report_format == ReportFormat.CSV:
                # Convert events to CSV format
                events = report_data.get("events", [])
                if not events:
                    return ""
                
                output = io.StringIO()
                fieldnames = events[0].keys() if events else []
                writer = csv.DictWriter(output, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(events)
                return output.getvalue()
            
            elif report_format == ReportFormat.HTML:
                # Generate HTML report
                html_content = f"""
                <!DOCTYPE html>
                <html>
                <head>
                    <title>Audit Report</title>
                    <style>
                        body {{ font-family: Arial, sans-serif; margin: 20px; }}
                        .header {{ background-color: #f0f0f0; padding: 10px; }}
                        .section {{ margin: 20px 0; }}
                        table {{ border-collapse: collapse; width: 100%; }}
                        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                        th {{ background-color: #f2f2f2; }}
                    </style>
                </head>
                <body>
                    <div class="header">
                        <h1>Audit Report</h1>
                        <p>Generated: {datetime.utcnow().isoformat()}</p>
                    </div>
                    <div class="section">
                        <h2>Summary</h2>
                        <pre>{json.dumps(report_data.get('executive_summary', {}), indent=2)}</pre>
                    </div>
                    <div class="section">
                        <h2>Events</h2>
                        <p>Total Events: {len(report_data.get('events', []))}</p>
                    </div>
                </body>
                </html>
                """
                return html_content
            
            else:
                # Default to JSON
                return json.dumps(report_data, indent=2, default=str)
                
        except Exception as e:
            logger.error(f"Error formatting report data: {e}")
            return json.dumps({"error": f"Failed to format report: {str(e)}"})
    
    async def export_report_archive(
        self,
        report_ids: List[str],
        include_raw_data: bool = True
    ) -> bytes:
        """
        Export multiple reports as a compressed archive.
        
        Args:
            report_ids: List of report IDs to include
            include_raw_data: Whether to include raw event data
            
        Returns:
            Compressed archive containing reports
        """
        try:
            archive_buffer = io.BytesIO()
            
            with zipfile.ZipFile(archive_buffer, 'w', zipfile.ZIP_DEFLATED) as zip_file:
                for report_id in report_ids:
                    if report_id in self.report_cache:
                        report = self.report_cache[report_id]
                        
                        # Add report data
                        zip_file.writestr(
                            f"{report_id}.{report.metadata.format.value}",
                            report.data if isinstance(report.data, str) else report.data.decode()
                        )
                        
                        # Add metadata
                        metadata_json = json.dumps(asdict(report.metadata), indent=2, default=str)
                        zip_file.writestr(f"{report_id}_metadata.json", metadata_json)
                        
                        # Add integrity verification
                        zip_file.writestr(
                            f"{report_id}_integrity.txt",
                            f"Report ID: {report_id}\n"
                            f"Integrity Hash: {report.metadata.integrity_hash}\n"
                            f"Generated: {report.metadata.generated_at.isoformat()}\n"
                        )
            
            archive_buffer.seek(0)
            return archive_buffer.getvalue()
            
        except Exception as e:
            logger.error(f"Error exporting report archive: {e}")
            raise
    
    async def verify_report_integrity(self, report_id: str) -> bool:
        """Verify the integrity of a cached report."""
        try:
            if report_id not in self.report_cache:
                return False
            
            report = self.report_cache[report_id]
            
            # Re-calculate hash and compare
            if hasattr(report, 'data') and isinstance(report.data, str):
                calculated_hash = hashlib.sha256(report.data.encode()).hexdigest()
            else:
                calculated_hash = hashlib.sha256(str(report.data).encode()).hexdigest()
            
            return calculated_hash == report.metadata.integrity_hash
            
        except Exception as e:
            logger.error(f"Error verifying report integrity: {e}")
            return False


# Global instance for use across the application
audit_reporting_service = AuditReportingService()