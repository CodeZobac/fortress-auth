"""
Log Analysis Service for Real-time Security Event Detection and Correlation.

This module integrates log correlation, audit reporting, and real-time analysis
to provide comprehensive security monitoring and incident detection capabilities.
"""

import asyncio
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import logging
from collections import defaultdict, deque

from app.config import settings
from app.utils.logging import get_service_logger
from app.services.audit_logger import audit_logger, AuditEventSeverity, AuditEventCategory
from app.services.log_correlation_service import log_correlation_service, SecurityIncident
from app.services.audit_reporting_service import audit_reporting_service, ReportFilter, ComplianceStandard

logger = get_service_logger("log_analysis")


class AnalysisType(Enum):
    """Types of log analysis."""
    REAL_TIME = "real_time"
    BATCH = "batch"
    FORENSIC = "forensic"
    COMPLIANCE = "compliance"


@dataclass
class AnalysisResult:
    """Result of log analysis."""
    analysis_id: str
    analysis_type: AnalysisType
    start_time: datetime
    end_time: datetime
    events_analyzed: int
    incidents_detected: int
    security_score: float
    risk_level: str
    findings: List[Dict[str, Any]]
    recommendations: List[str]
    metadata: Dict[str, Any]


@dataclass
class SecurityMetrics:
    """Security metrics from log analysis."""
    total_events: int
    authentication_events: int
    failed_authentications: int
    security_incidents: int
    high_risk_events: int
    unique_users: int
    unique_ips: int
    threat_score_average: float
    success_rate: float
    analysis_period_hours: float


class LogAnalysisService:
    """
    Comprehensive log analysis service that integrates correlation, reporting,
    and real-time security monitoring capabilities.
    """
    
    def __init__(self):
        self.analysis_cache = {}
        self.real_time_buffer = deque(maxlen=1000)
        self.metrics_cache = {}
        self.analysis_tasks = {}
        
    async def start_real_time_analysis(self):
        """Start real-time log analysis and correlation."""
        try:
            logger.info("Starting real-time log analysis service")
            
            # Start background task for real-time analysis
            self.analysis_tasks["real_time"] = asyncio.create_task(
                self._real_time_analysis_loop()
            )
            
            # Start background task for periodic batch analysis
            self.analysis_tasks["batch"] = asyncio.create_task(
                self._batch_analysis_loop()
            )
            
            # Start background task for metrics collection
            self.analysis_tasks["metrics"] = asyncio.create_task(
                self._metrics_collection_loop()
            )
            
            logger.info("Real-time log analysis service started successfully")
            
        except Exception as e:
            logger.error(f"Error starting real-time analysis: {e}")
            raise
    
    async def stop_real_time_analysis(self):
        """Stop real-time log analysis."""
        try:
            logger.info("Stopping real-time log analysis service")
            
            # Cancel all background tasks
            for task_name, task in self.analysis_tasks.items():
                if task and not task.done():
                    task.cancel()
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
                    logger.info(f"Stopped {task_name} analysis task")
            
            self.analysis_tasks.clear()
            logger.info("Real-time log analysis service stopped")
            
        except Exception as e:
            logger.error(f"Error stopping real-time analysis: {e}")
    
    async def analyze_event_real_time(self, event_data: Dict[str, Any]) -> List[SecurityIncident]:
        """
        Analyze a single event in real-time for security threats.
        
        Args:
            event_data: Audit event data
            
        Returns:
            List of detected security incidents
        """
        try:
            # Add event to real-time buffer
            self.real_time_buffer.append(event_data)
            
            # Perform correlation analysis
            incidents = await log_correlation_service.analyze_event(event_data)
            
            # Update real-time metrics
            await self._update_real_time_metrics(event_data, incidents)
            
            # Log significant incidents
            for incident in incidents:
                if incident.severity in [AuditEventSeverity.HIGH, AuditEventSeverity.CRITICAL]:
                    await audit_logger.log_security_event(
                        event_type="real_time_incident_detected",
                        severity=incident.severity,
                        user_id=event_data.get("user_id"),
                        ip_address=event_data.get("ip_address"),
                        threat_indicators={
                            "incident_id": incident.incident_id,
                            "rule_type": incident.rule_type.value,
                            "confidence": "high"
                        },
                        response_action="real_time_alert",
                        metadata={
                            "analysis_type": "real_time",
                            "event_count": incident.event_count,
                            "affected_entities": incident.affected_entities
                        }
                    )
            
            return incidents
            
        except Exception as e:
            logger.error(f"Error in real-time event analysis: {e}")
            return []
    
    async def perform_batch_analysis(
        self,
        start_date: datetime,
        end_date: datetime,
        analysis_type: AnalysisType = AnalysisType.BATCH
    ) -> AnalysisResult:
        """
        Perform comprehensive batch analysis of audit logs.
        
        Args:
            start_date: Start date for analysis
            end_date: End date for analysis
            analysis_type: Type of analysis to perform
            
        Returns:
            Analysis results with findings and recommendations
        """
        try:
            analysis_id = f"batch_{analysis_type.value}_{int(datetime.utcnow().timestamp())}"
            start_time = datetime.utcnow()
            
            logger.info(f"Starting batch analysis {analysis_id} for period {start_date} to {end_date}")
            
            # Get events for analysis period
            events = await audit_logger.search_events(
                start_date=start_date,
                end_date=end_date,
                limit=50000  # Large limit for comprehensive analysis
            )
            
            # Perform correlation analysis on all events
            all_incidents = []
            for event in events:
                incidents = await log_correlation_service.analyze_event(event)
                all_incidents.extend(incidents)
            
            # Generate security metrics
            metrics = await self._calculate_security_metrics(events, start_date, end_date)
            
            # Analyze patterns and trends
            patterns = await self._analyze_patterns(events)
            
            # Generate findings
            findings = await self._generate_analysis_findings(events, all_incidents, patterns)
            
            # Calculate security score
            security_score = await self._calculate_security_score(metrics, all_incidents)
            
            # Determine risk level
            risk_level = self._determine_risk_level(security_score, all_incidents)
            
            # Generate recommendations
            recommendations = await self._generate_analysis_recommendations(
                metrics, all_incidents, patterns
            )
            
            end_time = datetime.utcnow()
            
            # Create analysis result
            analysis_result = AnalysisResult(
                analysis_id=analysis_id,
                analysis_type=analysis_type,
                start_time=start_time,
                end_time=end_time,
                events_analyzed=len(events),
                incidents_detected=len(all_incidents),
                security_score=security_score,
                risk_level=risk_level,
                findings=findings,
                recommendations=recommendations,
                metadata={
                    "analysis_period": {
                        "start": start_date.isoformat(),
                        "end": end_date.isoformat(),
                        "duration_hours": (end_date - start_date).total_seconds() / 3600
                    },
                    "metrics": asdict(metrics),
                    "patterns": patterns,
                    "processing_time_seconds": (end_time - start_time).total_seconds()
                }
            )
            
            # Cache analysis result
            self.analysis_cache[analysis_id] = analysis_result
            
            # Log analysis completion
            await audit_logger.log_admin_event(
                event_type="batch_analysis_completed",
                admin_user_id="system",
                action="perform_batch_analysis",
                metadata={
                    "analysis_id": analysis_id,
                    "events_analyzed": len(events),
                    "incidents_detected": len(all_incidents),
                    "security_score": security_score,
                    "risk_level": risk_level
                }
            )
            
            logger.info(f"Completed batch analysis {analysis_id}: {len(events)} events, {len(all_incidents)} incidents")
            
            return analysis_result
            
        except Exception as e:
            logger.error(f"Error performing batch analysis: {e}")
            raise
    
    async def generate_security_dashboard_data(self) -> Dict[str, Any]:
        """
        Generate data for security monitoring dashboard.
        
        Returns:
            Dashboard data with current security status
        """
        try:
            # Get recent events (last 24 hours)
            end_date = datetime.utcnow()
            start_date = end_date - timedelta(hours=24)
            
            recent_events = await audit_logger.search_events(
                start_date=start_date,
                end_date=end_date,
                limit=5000
            )
            
            # Calculate current metrics
            metrics = await self._calculate_security_metrics(recent_events, start_date, end_date)
            
            # Get active incidents
            active_incidents = await log_correlation_service.get_active_incidents()
            
            # Get correlation metrics
            correlation_metrics = await log_correlation_service.get_correlation_metrics()
            
            # Calculate trends (compare with previous 24 hours)
            prev_start_date = start_date - timedelta(hours=24)
            prev_events = await audit_logger.search_events(
                start_date=prev_start_date,
                end_date=start_date,
                limit=5000
            )
            prev_metrics = await self._calculate_security_metrics(prev_events, prev_start_date, start_date)
            
            # Calculate trends
            trends = {
                "total_events": self._calculate_trend(metrics.total_events, prev_metrics.total_events),
                "failed_authentications": self._calculate_trend(
                    metrics.failed_authentications, prev_metrics.failed_authentications
                ),
                "security_incidents": self._calculate_trend(
                    metrics.security_incidents, prev_metrics.security_incidents
                ),
                "threat_score_average": self._calculate_trend(
                    metrics.threat_score_average, prev_metrics.threat_score_average
                )
            }
            
            # Get top threat sources
            threat_sources = await self._get_top_threat_sources(recent_events)
            
            # Get event timeline
            event_timeline = await self._generate_event_timeline(recent_events)
            
            dashboard_data = {
                "timestamp": datetime.utcnow().isoformat(),
                "period": {
                    "start": start_date.isoformat(),
                    "end": end_date.isoformat(),
                    "hours": 24
                },
                "current_metrics": asdict(metrics),
                "trends": trends,
                "active_incidents": [
                    {
                        "incident_id": incident.incident_id,
                        "rule_type": incident.rule_type.value,
                        "severity": incident.severity.value,
                        "title": incident.title,
                        "event_count": incident.event_count,
                        "created_at": incident.created_at.isoformat()
                    }
                    for incident in active_incidents
                ],
                "correlation_metrics": {
                    "total_events_processed": correlation_metrics.total_events_processed,
                    "incidents_detected": correlation_metrics.incidents_detected,
                    "rules_triggered": correlation_metrics.rules_triggered,
                    "processing_time_ms": correlation_metrics.processing_time_ms
                },
                "threat_sources": threat_sources,
                "event_timeline": event_timeline,
                "security_status": {
                    "overall_score": await self._calculate_security_score(metrics, active_incidents),
                    "risk_level": self._determine_risk_level(
                        await self._calculate_security_score(metrics, active_incidents),
                        active_incidents
                    ),
                    "alerts_count": len([i for i in active_incidents if i.severity in [AuditEventSeverity.HIGH, AuditEventSeverity.CRITICAL]])
                }
            }
            
            return dashboard_data
            
        except Exception as e:
            logger.error(f"Error generating dashboard data: {e}")
            return {}
    
    async def _real_time_analysis_loop(self):
        """Background loop for real-time analysis."""
        try:
            while True:
                # Process events in real-time buffer
                if self.real_time_buffer:
                    # Get recent events for pattern analysis
                    recent_events = list(self.real_time_buffer)[-100:]  # Last 100 events
                    
                    # Look for immediate threats
                    for event in recent_events[-10:]:  # Analyze last 10 events
                        await self.analyze_event_real_time(event)
                
                # Sleep for real-time processing interval
                await asyncio.sleep(5)  # 5-second intervals
                
        except asyncio.CancelledError:
            logger.info("Real-time analysis loop cancelled")
        except Exception as e:
            logger.error(f"Error in real-time analysis loop: {e}")
    
    async def _batch_analysis_loop(self):
        """Background loop for periodic batch analysis."""
        try:
            while True:
                # Perform hourly batch analysis
                end_date = datetime.utcnow()
                start_date = end_date - timedelta(hours=1)
                
                await self.perform_batch_analysis(start_date, end_date, AnalysisType.BATCH)
                
                # Sleep for 1 hour
                await asyncio.sleep(3600)
                
        except asyncio.CancelledError:
            logger.info("Batch analysis loop cancelled")
        except Exception as e:
            logger.error(f"Error in batch analysis loop: {e}")
    
    async def _metrics_collection_loop(self):
        """Background loop for metrics collection."""
        try:
            while True:
                # Collect and cache current metrics
                end_date = datetime.utcnow()
                start_date = end_date - timedelta(minutes=15)  # 15-minute window
                
                events = await audit_logger.search_events(
                    start_date=start_date,
                    end_date=end_date,
                    limit=1000
                )
                
                metrics = await self._calculate_security_metrics(events, start_date, end_date)
                self.metrics_cache[end_date.isoformat()] = metrics
                
                # Keep only recent metrics (last 24 hours)
                cutoff_time = end_date - timedelta(hours=24)
                self.metrics_cache = {
                    k: v for k, v in self.metrics_cache.items()
                    if datetime.fromisoformat(k) > cutoff_time
                }
                
                # Sleep for 15 minutes
                await asyncio.sleep(900)
                
        except asyncio.CancelledError:
            logger.info("Metrics collection loop cancelled")
        except Exception as e:
            logger.error(f"Error in metrics collection loop: {e}")
    
    async def _calculate_security_metrics(
        self,
        events: List[Dict[str, Any]],
        start_date: datetime,
        end_date: datetime
    ) -> SecurityMetrics:
        """Calculate security metrics from events."""
        try:
            total_events = len(events)
            
            # Count different event types
            auth_events = len([e for e in events if "auth" in e.get("event_type", "").lower()])
            failed_auth = len([
                e for e in events 
                if "auth" in e.get("event_type", "").lower() and not e.get("success", True)
            ])
            security_incidents = len([e for e in events if e.get("event_category") == "security"])
            high_risk_events = len([e for e in events if e.get("threat_score", 0) > 70])
            
            # Count unique entities
            unique_users = len(set(e.get("user_id") for e in events if e.get("user_id")))
            unique_ips = len(set(e.get("ip_address") for e in events if e.get("ip_address")))
            
            # Calculate averages
            threat_scores = [e.get("threat_score", 0) for e in events]
            threat_score_avg = sum(threat_scores) / len(threat_scores) if threat_scores else 0
            
            successful_events = len([e for e in events if e.get("success", True)])
            success_rate = (successful_events / total_events * 100) if total_events > 0 else 100
            
            analysis_period_hours = (end_date - start_date).total_seconds() / 3600
            
            return SecurityMetrics(
                total_events=total_events,
                authentication_events=auth_events,
                failed_authentications=failed_auth,
                security_incidents=security_incidents,
                high_risk_events=high_risk_events,
                unique_users=unique_users,
                unique_ips=unique_ips,
                threat_score_average=threat_score_avg,
                success_rate=success_rate,
                analysis_period_hours=analysis_period_hours
            )
            
        except Exception as e:
            logger.error(f"Error calculating security metrics: {e}")
            return SecurityMetrics(0, 0, 0, 0, 0, 0, 0, 0.0, 100.0, 0.0)
    
    async def _analyze_patterns(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Analyze patterns in events."""
        try:
            patterns = {}
            
            # Time-based patterns
            hourly_distribution = defaultdict(int)
            for event in events:
                try:
                    timestamp = datetime.fromisoformat(event.get("timestamp"))
                    hour = timestamp.hour
                    hourly_distribution[hour] += 1
                except:
                    continue
            
            patterns["hourly_distribution"] = dict(hourly_distribution)
            
            # IP-based patterns
            ip_activity = defaultdict(int)
            for event in events:
                ip = event.get("ip_address")
                if ip:
                    ip_activity[ip] += 1
            
            # Find top active IPs
            top_ips = sorted(ip_activity.items(), key=lambda x: x[1], reverse=True)[:10]
            patterns["top_active_ips"] = dict(top_ips)
            
            # Event type patterns
            event_type_distribution = defaultdict(int)
            for event in events:
                event_type = event.get("event_type", "unknown")
                event_type_distribution[event_type] += 1
            
            patterns["event_type_distribution"] = dict(event_type_distribution)
            
            # Failure patterns
            failure_patterns = defaultdict(int)
            for event in events:
                if not event.get("success", True):
                    event_type = event.get("event_type", "unknown")
                    failure_patterns[event_type] += 1
            
            patterns["failure_patterns"] = dict(failure_patterns)
            
            return patterns
            
        except Exception as e:
            logger.error(f"Error analyzing patterns: {e}")
            return {}
    
    async def _generate_analysis_findings(
        self,
        events: List[Dict[str, Any]],
        incidents: List[SecurityIncident],
        patterns: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Generate analysis findings."""
        findings = []
        
        try:
            # High-level findings
            if len(incidents) > 0:
                critical_incidents = [i for i in incidents if i.severity == AuditEventSeverity.CRITICAL]
                if critical_incidents:
                    findings.append({
                        "type": "critical_security_incidents",
                        "severity": "critical",
                        "title": f"{len(critical_incidents)} Critical Security Incidents Detected",
                        "description": f"Found {len(critical_incidents)} critical security incidents requiring immediate attention",
                        "count": len(critical_incidents),
                        "recommendation": "Investigate and respond to all critical incidents immediately"
                    })
            
            # Pattern-based findings
            top_ips = patterns.get("top_active_ips", {})
            if top_ips:
                max_ip_activity = max(top_ips.values())
                if max_ip_activity > 100:  # Threshold for suspicious activity
                    findings.append({
                        "type": "high_ip_activity",
                        "severity": "medium",
                        "title": "High Activity from Single IP Address",
                        "description": f"IP address with {max_ip_activity} events detected",
                        "count": max_ip_activity,
                        "recommendation": "Investigate high-activity IP addresses for potential attacks"
                    })
            
            # Failure rate findings
            total_events = len(events)
            failed_events = len([e for e in events if not e.get("success", True)])
            if total_events > 0:
                failure_rate = (failed_events / total_events) * 100
                if failure_rate > 20:  # 20% failure rate threshold
                    findings.append({
                        "type": "high_failure_rate",
                        "severity": "medium",
                        "title": f"High Failure Rate: {failure_rate:.1f}%",
                        "description": f"System experiencing {failure_rate:.1f}% failure rate",
                        "count": failed_events,
                        "recommendation": "Investigate causes of high failure rate"
                    })
            
            return findings
            
        except Exception as e:
            logger.error(f"Error generating analysis findings: {e}")
            return []
    
    async def _calculate_security_score(
        self,
        metrics: SecurityMetrics,
        incidents: List[SecurityIncident]
    ) -> float:
        """Calculate overall security score (0-100)."""
        try:
            score = 100.0  # Start with perfect score
            
            # Deduct points for incidents
            critical_incidents = len([i for i in incidents if i.severity == AuditEventSeverity.CRITICAL])
            high_incidents = len([i for i in incidents if i.severity == AuditEventSeverity.HIGH])
            
            score -= critical_incidents * 20  # 20 points per critical incident
            score -= high_incidents * 10     # 10 points per high incident
            
            # Deduct points for high failure rate
            if metrics.total_events > 0:
                failure_rate = (metrics.total_events - (metrics.total_events * metrics.success_rate / 100)) / metrics.total_events
                score -= failure_rate * 30  # Up to 30 points for failure rate
            
            # Deduct points for high threat scores
            if metrics.threat_score_average > 50:
                score -= (metrics.threat_score_average - 50) / 2  # Deduct based on threat score
            
            # Ensure score is within bounds
            return max(0.0, min(100.0, score))
            
        except Exception as e:
            logger.error(f"Error calculating security score: {e}")
            return 50.0  # Default to medium score on error
    
    def _determine_risk_level(self, security_score: float, incidents: List[SecurityIncident]) -> str:
        """Determine risk level based on security score and incidents."""
        try:
            critical_incidents = len([i for i in incidents if i.severity == AuditEventSeverity.CRITICAL])
            
            if critical_incidents > 0 or security_score < 30:
                return "critical"
            elif security_score < 50:
                return "high"
            elif security_score < 70:
                return "medium"
            else:
                return "low"
                
        except Exception as e:
            logger.error(f"Error determining risk level: {e}")
            return "medium"
    
    async def _generate_analysis_recommendations(
        self,
        metrics: SecurityMetrics,
        incidents: List[SecurityIncident],
        patterns: Dict[str, Any]
    ) -> List[str]:
        """Generate analysis recommendations."""
        recommendations = []
        
        try:
            # Incident-based recommendations
            if incidents:
                critical_count = len([i for i in incidents if i.severity == AuditEventSeverity.CRITICAL])
                if critical_count > 0:
                    recommendations.append(
                        f"Immediately investigate and respond to {critical_count} critical security incidents"
                    )
            
            # Metrics-based recommendations
            if metrics.failed_authentications > 50:
                recommendations.append(
                    "Implement stronger authentication controls to reduce failed login attempts"
                )
            
            if metrics.threat_score_average > 60:
                recommendations.append(
                    "Enhance threat detection capabilities and review security policies"
                )
            
            if metrics.success_rate < 90:
                recommendations.append(
                    "Investigate system reliability issues affecting success rate"
                )
            
            # Pattern-based recommendations
            top_ips = patterns.get("top_active_ips", {})
            if top_ips and max(top_ips.values()) > 200:
                recommendations.append(
                    "Implement rate limiting for high-activity IP addresses"
                )
            
            return recommendations
            
        except Exception as e:
            logger.error(f"Error generating recommendations: {e}")
            return []
    
    def _calculate_trend(self, current: float, previous: float) -> Dict[str, Any]:
        """Calculate trend between current and previous values."""
        try:
            if previous == 0:
                return {"direction": "stable", "change_percent": 0.0}
            
            change_percent = ((current - previous) / previous) * 100
            
            if abs(change_percent) < 5:  # Less than 5% change
                direction = "stable"
            elif change_percent > 0:
                direction = "increasing"
            else:
                direction = "decreasing"
            
            return {
                "direction": direction,
                "change_percent": round(change_percent, 2)
            }
            
        except Exception as e:
            logger.error(f"Error calculating trend: {e}")
            return {"direction": "stable", "change_percent": 0.0}
    
    async def _get_top_threat_sources(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Get top threat sources from events."""
        try:
            threat_sources = defaultdict(lambda: {"count": 0, "max_threat_score": 0})
            
            for event in events:
                threat_score = event.get("threat_score", 0)
                if threat_score > 30:  # Only consider events with significant threat scores
                    ip_address = event.get("ip_address")
                    if ip_address:
                        threat_sources[ip_address]["count"] += 1
                        threat_sources[ip_address]["max_threat_score"] = max(
                            threat_sources[ip_address]["max_threat_score"],
                            threat_score
                        )
            
            # Sort by threat score and count
            sorted_sources = sorted(
                threat_sources.items(),
                key=lambda x: (x[1]["max_threat_score"], x[1]["count"]),
                reverse=True
            )
            
            return [
                {
                    "ip_address": ip,
                    "event_count": data["count"],
                    "max_threat_score": data["max_threat_score"]
                }
                for ip, data in sorted_sources[:10]  # Top 10
            ]
            
        except Exception as e:
            logger.error(f"Error getting top threat sources: {e}")
            return []
    
    async def _generate_event_timeline(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Generate event timeline for dashboard."""
        try:
            # Group events by hour
            hourly_events = defaultdict(lambda: {"total": 0, "failed": 0, "high_threat": 0})
            
            for event in events:
                try:
                    timestamp = datetime.fromisoformat(event.get("timestamp"))
                    hour_key = timestamp.replace(minute=0, second=0, microsecond=0).isoformat()
                    
                    hourly_events[hour_key]["total"] += 1
                    
                    if not event.get("success", True):
                        hourly_events[hour_key]["failed"] += 1
                    
                    if event.get("threat_score", 0) > 70:
                        hourly_events[hour_key]["high_threat"] += 1
                        
                except:
                    continue
            
            # Convert to timeline format
            timeline = []
            for hour, counts in sorted(hourly_events.items()):
                timeline.append({
                    "timestamp": hour,
                    "total_events": counts["total"],
                    "failed_events": counts["failed"],
                    "high_threat_events": counts["high_threat"]
                })
            
            return timeline[-24:]  # Last 24 hours
            
        except Exception as e:
            logger.error(f"Error generating event timeline: {e}")
            return []
    
    async def _update_real_time_metrics(
        self,
        event_data: Dict[str, Any],
        incidents: List[SecurityIncident]
    ):
        """Update real-time metrics based on new event."""
        try:
            # This would update real-time metrics dashboard
            # Implementation depends on specific monitoring system
            pass
            
        except Exception as e:
            logger.error(f"Error updating real-time metrics: {e}")


# Global instance for use across the application
log_analysis_service = LogAnalysisService()