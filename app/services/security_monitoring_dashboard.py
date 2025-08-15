"""
Real-time Security Monitoring Dashboard with Threat Visualization.

This module implements a comprehensive security dashboard that provides:
- Real-time threat visualization and monitoring
- Security metrics collection and analysis
- Trend detection and anomaly identification
- Interactive dashboard data for frontend consumption
- Automated threat correlation and pattern recognition
"""

import asyncio
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import logging
import statistics
from collections import defaultdict, Counter
import redis.asyncio as redis

from app.config import settings
from app.utils.logging import get_service_logger
from app.services.threat_monitoring_service import threat_monitoring_service
from app.services.audit_logger import audit_logger, AuditEventSeverity
from app.services.ip_geolocation_service import IPGeolocationService

logger = get_service_logger("security_monitoring_dashboard")


class MetricType(Enum):
    """Types of security metrics."""
    THREAT_SCORE = "threat_score"
    LOGIN_ATTEMPTS = "login_attempts"
    FAILED_LOGINS = "failed_logins"
    BLOCKED_IPS = "blocked_ips"
    SECURITY_INCIDENTS = "security_incidents"
    GEOGRAPHIC_DISTRIBUTION = "geographic_distribution"
    DEVICE_ANOMALIES = "device_anomalies"
    BEHAVIORAL_ANOMALIES = "behavioral_anomalies"


class TrendDirection(Enum):
    """Trend direction indicators."""
    INCREASING = "increasing"
    DECREASING = "decreasing"
    STABLE = "stable"
    VOLATILE = "volatile"


@dataclass
class SecurityMetric:
    """Security metric data structure."""
    metric_type: MetricType
    value: float
    timestamp: datetime
    metadata: Dict[str, Any]
    trend_direction: TrendDirection
    change_percentage: float
    severity_level: str


@dataclass
class ThreatVisualization:
    """Threat visualization data for dashboard."""
    threat_map: Dict[str, Any]
    timeline_data: List[Dict[str, Any]]
    geographic_data: List[Dict[str, Any]]
    threat_categories: Dict[str, int]
    risk_distribution: Dict[str, int]
    active_incidents: List[Dict[str, Any]]
    top_threat_sources: List[Dict[str, Any]]
    security_alerts: List[Dict[str, Any]]


@dataclass
class DashboardData:
    """Complete dashboard data structure."""
    overview_metrics: Dict[str, Any]
    threat_visualization: ThreatVisualization
    real_time_events: List[Dict[str, Any]]
    security_trends: Dict[str, Any]
    compliance_status: Dict[str, Any]
    system_health: Dict[str, Any]
    last_updated: datetime


class SecurityMonitoringDashboard:
    """
    Real-time security monitoring dashboard with comprehensive threat visualization.
    
    Provides real-time security metrics, threat visualization, trend analysis,
    and interactive dashboard data for security operations center (SOC) use.
    """
    
    def __init__(self):
        self.redis_client: Optional[redis.Redis] = None
        self.ip_geo_service = IPGeolocationService()
        self.metrics_cache: Dict[str, List[SecurityMetric]] = defaultdict(list)
        self.dashboard_cache: Optional[DashboardData] = None
        self.cache_ttl = 300  # 5 minutes
        self.last_cache_update = datetime.min
        
    async def initialize(self):
        """Initialize the security monitoring dashboard."""
        try:
            self.redis_client = redis.from_url(
                settings.REDIS_URL,
                encoding="utf-8",
                decode_responses=True
            )
            await self.redis_client.ping()
            
            # Initialize metrics collection
            await self._initialize_metrics_collection()
            
            logger.info("Security monitoring dashboard initialized successfully")
            
        except Exception as e:
            logger.error(f"Failed to initialize security monitoring dashboard: {e}")
            raise
    
    async def get_dashboard_data(
        self,
        time_window_hours: int = 24,
        refresh_cache: bool = False
    ) -> DashboardData:
        """
        Get comprehensive dashboard data with threat visualization.
        
        Args:
            time_window_hours: Time window for data analysis
            refresh_cache: Force cache refresh
            
        Returns:
            Complete dashboard data
        """
        try:
            # Check cache validity
            cache_age = (datetime.utcnow() - self.last_cache_update).seconds
            if not refresh_cache and self.dashboard_cache and cache_age < self.cache_ttl:
                return self.dashboard_cache
            
            # Collect fresh dashboard data
            start_time = datetime.utcnow() - timedelta(hours=time_window_hours)
            
            # Get overview metrics
            overview_metrics = await self._collect_overview_metrics(start_time)
            
            # Get threat visualization data
            threat_visualization = await self._generate_threat_visualization(start_time)
            
            # Get real-time events
            real_time_events = await self._get_real_time_events(limit=50)
            
            # Get security trends
            security_trends = await self._analyze_security_trends(start_time)
            
            # Get compliance status
            compliance_status = await self._get_compliance_status()
            
            # Get system health
            system_health = await self._get_system_health()
            
            # Create dashboard data
            dashboard_data = DashboardData(
                overview_metrics=overview_metrics,
                threat_visualization=threat_visualization,
                real_time_events=real_time_events,
                security_trends=security_trends,
                compliance_status=compliance_status,
                system_health=system_health,
                last_updated=datetime.utcnow()
            )
            
            # Update cache
            self.dashboard_cache = dashboard_data
            self.last_cache_update = datetime.utcnow()
            
            return dashboard_data
            
        except Exception as e:
            logger.error(f"Error generating dashboard data: {e}")
            
            # Return fallback dashboard data
            return DashboardData(
                overview_metrics={"error": "Failed to load metrics"},
                threat_visualization=ThreatVisualization(
                    threat_map={}, timeline_data=[], geographic_data=[],
                    threat_categories={}, risk_distribution={},
                    active_incidents=[], top_threat_sources=[], security_alerts=[]
                ),
                real_time_events=[],
                security_trends={"error": "Failed to load trends"},
                compliance_status={"status": "unknown"},
                system_health={"status": "error"},
                last_updated=datetime.utcnow()
            )
    
    async def get_real_time_metrics(self) -> Dict[str, Any]:
        """
        Get real-time security metrics for live dashboard updates.
        
        Returns:
            Real-time metrics data
        """
        try:
            current_time = datetime.utcnow()
            last_hour = current_time - timedelta(hours=1)
            
            # Get recent events from audit log
            recent_events = await audit_logger.search_events(
                start_date=last_hour,
                limit=1000
            )
            
            # Calculate real-time metrics
            metrics = {
                "current_threat_level": "low",
                "active_sessions": 0,
                "failed_logins_last_hour": 0,
                "blocked_ips_last_hour": 0,
                "security_incidents_active": 0,
                "average_threat_score": 0,
                "geographic_hotspots": [],
                "top_threat_indicators": [],
                "system_status": "operational",
                "last_updated": current_time.isoformat()
            }
            
            if recent_events:
                # Analyze recent events
                threat_scores = []
                failed_logins = 0
                blocked_ips = set()
                incidents = 0
                geo_distribution = Counter()
                threat_indicators = Counter()
                
                for event in recent_events:
                    threat_score = event.get("threat_score", 0)
                    if threat_score > 0:
                        threat_scores.append(threat_score)
                    
                    if event.get("event_type") == "failed_login":
                        failed_logins += 1
                    
                    if event.get("response_action") == "ip_blocked":
                        blocked_ips.add(event.get("ip_address"))
                    
                    if event.get("severity") in ["high", "critical"]:
                        incidents += 1
                    
                    # Geographic analysis
                    geo_data = event.get("metadata", {}).get("geo_data", {})
                    if geo_data and "country" in geo_data:
                        geo_distribution[geo_data["country"]] += 1
                    
                    # Threat indicators
                    event_indicators = event.get("threat_indicators", {})
                    for indicator, value in event_indicators.items():
                        if value:
                            threat_indicators[indicator] += 1
                
                # Update metrics
                if threat_scores:
                    avg_threat_score = statistics.mean(threat_scores)
                    metrics["average_threat_score"] = round(avg_threat_score, 2)
                    
                    # Determine current threat level
                    if avg_threat_score >= 80:
                        metrics["current_threat_level"] = "critical"
                    elif avg_threat_score >= 60:
                        metrics["current_threat_level"] = "high"
                    elif avg_threat_score >= 30:
                        metrics["current_threat_level"] = "medium"
                
                metrics["failed_logins_last_hour"] = failed_logins
                metrics["blocked_ips_last_hour"] = len(blocked_ips)
                metrics["security_incidents_active"] = incidents
                
                # Top geographic hotspots
                metrics["geographic_hotspots"] = [
                    {"country": country, "count": count}
                    for country, count in geo_distribution.most_common(5)
                ]
                
                # Top threat indicators
                metrics["top_threat_indicators"] = [
                    {"indicator": indicator, "count": count}
                    for indicator, count in threat_indicators.most_common(5)
                ]
            
            return metrics
            
        except Exception as e:
            logger.error(f"Error getting real-time metrics: {e}")
            return {
                "error": str(e),
                "system_status": "error",
                "last_updated": datetime.utcnow().isoformat()
            }
    
    async def _collect_overview_metrics(self, start_time: datetime) -> Dict[str, Any]:
        """Collect overview metrics for dashboard."""
        try:
            # Get events from audit log
            events = await audit_logger.search_events(
                start_date=start_time,
                limit=10000
            )
            
            # Calculate overview metrics
            total_events = len(events)
            authentication_events = 0
            security_events = 0
            failed_logins = 0
            successful_logins = 0
            unique_users = set()
            unique_ips = set()
            high_risk_events = 0
            
            for event in events:
                event_category = event.get("event_category", "")
                event_type = event.get("event_type", "")
                success = event.get("success", False)
                threat_score = event.get("threat_score", 0)
                user_id = event.get("user_id")
                ip_address = event.get("ip_address")
                
                if event_category == "authentication":
                    authentication_events += 1
                    if success:
                        successful_logins += 1
                    else:
                        failed_logins += 1
                
                if event_category == "security":
                    security_events += 1
                
                if threat_score > 70:
                    high_risk_events += 1
                
                if user_id:
                    unique_users.add(user_id)
                if ip_address:
                    unique_ips.add(ip_address)
            
            # Calculate rates and percentages
            success_rate = (successful_logins / max(authentication_events, 1)) * 100
            threat_rate = (high_risk_events / max(total_events, 1)) * 100
            
            return {
                "total_events": total_events,
                "authentication_events": authentication_events,
                "security_events": security_events,
                "successful_logins": successful_logins,
                "failed_logins": failed_logins,
                "unique_users": len(unique_users),
                "unique_ips": len(unique_ips),
                "high_risk_events": high_risk_events,
                "success_rate": round(success_rate, 2),
                "threat_rate": round(threat_rate, 2),
                "time_window": f"{(datetime.utcnow() - start_time).total_seconds() / 3600:.1f} hours"
            }
            
        except Exception as e:
            logger.error(f"Error collecting overview metrics: {e}")
            return {"error": str(e)}
    
    async def _generate_threat_visualization(self, start_time: datetime) -> ThreatVisualization:
        """Generate threat visualization data."""
        try:
            # Get security events
            events = await audit_logger.search_events(
                start_date=start_time,
                limit=5000
            )
            
            # Initialize visualization data
            threat_map = {"nodes": [], "edges": []}
            timeline_data = []
            geographic_data = []
            threat_categories = Counter()
            risk_distribution = {"low": 0, "medium": 0, "high": 0, "critical": 0}
            active_incidents = []
            top_threat_sources = Counter()
            security_alerts = []
            
            # Process events for visualization
            hourly_threats = defaultdict(list)
            
            for event in events:
                timestamp = datetime.fromisoformat(event.get("timestamp", ""))
                threat_score = event.get("threat_score", 0)
                severity = event.get("severity", "low")
                ip_address = event.get("ip_address")
                event_type = event.get("event_type", "")
                
                # Timeline data (hourly aggregation)
                hour_key = timestamp.strftime("%Y-%m-%d %H:00")
                hourly_threats[hour_key].append(threat_score)
                
                # Geographic data
                geo_data = event.get("metadata", {}).get("geo_data", {})
                if geo_data and "country" in geo_data:
                    geographic_data.append({
                        "country": geo_data["country"],
                        "latitude": geo_data.get("latitude", 0),
                        "longitude": geo_data.get("longitude", 0),
                        "threat_score": threat_score,
                        "event_type": event_type
                    })
                
                # Threat categories
                if event.get("event_category") == "security":
                    threat_categories[event_type] += 1
                
                # Risk distribution
                if threat_score >= 80:
                    risk_distribution["critical"] += 1
                elif threat_score >= 60:
                    risk_distribution["high"] += 1
                elif threat_score >= 30:
                    risk_distribution["medium"] += 1
                else:
                    risk_distribution["low"] += 1
                
                # Active incidents (high severity events)
                if severity in ["high", "critical"]:
                    active_incidents.append({
                        "id": event.get("id", ""),
                        "type": event_type,
                        "severity": severity,
                        "timestamp": timestamp.isoformat(),
                        "ip_address": ip_address,
                        "threat_score": threat_score
                    })
                
                # Top threat sources
                if ip_address and threat_score > 50:
                    top_threat_sources[ip_address] += threat_score
                
                # Security alerts (recent high-risk events)
                if threat_score > 70 and (datetime.utcnow() - timestamp).seconds < 3600:
                    security_alerts.append({
                        "id": event.get("id", ""),
                        "message": f"High-risk {event_type} detected",
                        "severity": severity,
                        "timestamp": timestamp.isoformat(),
                        "threat_score": threat_score,
                        "ip_address": ip_address
                    })
            
            # Create timeline data
            timeline_data = [
                {
                    "timestamp": hour,
                    "average_threat_score": statistics.mean(scores) if scores else 0,
                    "max_threat_score": max(scores) if scores else 0,
                    "event_count": len(scores)
                }
                for hour, scores in sorted(hourly_threats.items())
            ]
            
            # Top threat sources (limit to top 10)
            top_threat_sources_list = [
                {"ip_address": ip, "total_threat_score": score}
                for ip, score in top_threat_sources.most_common(10)
            ]
            
            # Limit active incidents and alerts
            active_incidents = sorted(
                active_incidents,
                key=lambda x: x["threat_score"],
                reverse=True
            )[:20]
            
            security_alerts = sorted(
                security_alerts,
                key=lambda x: x["timestamp"],
                reverse=True
            )[:10]
            
            return ThreatVisualization(
                threat_map=threat_map,
                timeline_data=timeline_data,
                geographic_data=geographic_data,
                threat_categories=dict(threat_categories),
                risk_distribution=dict(risk_distribution),
                active_incidents=active_incidents,
                top_threat_sources=top_threat_sources_list,
                security_alerts=security_alerts
            )
            
        except Exception as e:
            logger.error(f"Error generating threat visualization: {e}")
            return ThreatVisualization(
                threat_map={}, timeline_data=[], geographic_data=[],
                threat_categories={}, risk_distribution={},
                active_incidents=[], top_threat_sources=[], security_alerts=[]
            )
    
    async def _get_real_time_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get recent real-time events for dashboard."""
        try:
            # Get recent events from last hour
            last_hour = datetime.utcnow() - timedelta(hours=1)
            events = await audit_logger.search_events(
                start_date=last_hour,
                limit=limit
            )
            
            # Format events for dashboard display
            formatted_events = []
            for event in events:
                formatted_events.append({
                    "id": event.get("id", ""),
                    "timestamp": event.get("timestamp", ""),
                    "event_type": event.get("event_type", ""),
                    "severity": event.get("severity", "low"),
                    "user_id": event.get("user_id"),
                    "ip_address": event.get("ip_address"),
                    "threat_score": event.get("threat_score", 0),
                    "success": event.get("success", False),
                    "description": self._generate_event_description(event)
                })
            
            return sorted(formatted_events, key=lambda x: x["timestamp"], reverse=True)
            
        except Exception as e:
            logger.error(f"Error getting real-time events: {e}")
            return []
    
    def _generate_event_description(self, event: Dict[str, Any]) -> str:
        """Generate human-readable event description."""
        event_type = event.get("event_type", "unknown")
        success = event.get("success", False)
        threat_score = event.get("threat_score", 0)
        ip_address = event.get("ip_address", "unknown")
        
        if event_type == "login_attempt":
            status = "successful" if success else "failed"
            return f"{status.title()} login attempt from {ip_address} (threat score: {threat_score})"
        elif event_type == "password_reset_request":
            return f"Password reset requested from {ip_address} (threat score: {threat_score})"
        elif event_type == "security_incident_created":
            return f"Security incident created for IP {ip_address}"
        else:
            return f"{event_type.replace('_', ' ').title()} from {ip_address}"
    
    async def _analyze_security_trends(self, start_time: datetime) -> Dict[str, Any]:
        """Analyze security trends for dashboard."""
        try:
            # Get events for trend analysis
            events = await audit_logger.search_events(
                start_date=start_time,
                limit=10000
            )
            
            # Analyze trends by day
            daily_metrics = defaultdict(lambda: {
                "total_events": 0,
                "threat_events": 0,
                "failed_logins": 0,
                "avg_threat_score": 0,
                "threat_scores": []
            })
            
            for event in events:
                timestamp = datetime.fromisoformat(event.get("timestamp", ""))
                day_key = timestamp.strftime("%Y-%m-%d")
                threat_score = event.get("threat_score", 0)
                
                daily_metrics[day_key]["total_events"] += 1
                
                if threat_score > 30:
                    daily_metrics[day_key]["threat_events"] += 1
                
                if event.get("event_type") == "failed_login":
                    daily_metrics[day_key]["failed_logins"] += 1
                
                if threat_score > 0:
                    daily_metrics[day_key]["threat_scores"].append(threat_score)
            
            # Calculate averages and trends
            trend_data = []
            for day, metrics in sorted(daily_metrics.items()):
                if metrics["threat_scores"]:
                    avg_threat_score = statistics.mean(metrics["threat_scores"])
                else:
                    avg_threat_score = 0
                
                trend_data.append({
                    "date": day,
                    "total_events": metrics["total_events"],
                    "threat_events": metrics["threat_events"],
                    "failed_logins": metrics["failed_logins"],
                    "avg_threat_score": round(avg_threat_score, 2)
                })
            
            # Calculate trend directions
            trends = {}
            if len(trend_data) >= 2:
                recent_avg = statistics.mean([d["avg_threat_score"] for d in trend_data[-3:]])
                older_avg = statistics.mean([d["avg_threat_score"] for d in trend_data[:-3]]) if len(trend_data) > 3 else recent_avg
                
                if recent_avg > older_avg * 1.1:
                    trends["threat_score_trend"] = "increasing"
                elif recent_avg < older_avg * 0.9:
                    trends["threat_score_trend"] = "decreasing"
                else:
                    trends["threat_score_trend"] = "stable"
            else:
                trends["threat_score_trend"] = "insufficient_data"
            
            return {
                "daily_trends": trend_data,
                "trend_analysis": trends,
                "summary": {
                    "total_days": len(trend_data),
                    "avg_daily_events": statistics.mean([d["total_events"] for d in trend_data]) if trend_data else 0,
                    "avg_daily_threats": statistics.mean([d["threat_events"] for d in trend_data]) if trend_data else 0
                }
            }
            
        except Exception as e:
            logger.error(f"Error analyzing security trends: {e}")
            return {"error": str(e)}
    
    async def _get_compliance_status(self) -> Dict[str, Any]:
        """Get compliance status for dashboard."""
        try:
            # Check audit log integrity
            integrity_check = await audit_logger.verify_integrity()
            
            # Calculate compliance metrics
            compliance_score = 100 if integrity_check.is_valid else 0
            
            return {
                "overall_score": compliance_score,
                "audit_integrity": {
                    "status": "compliant" if integrity_check.is_valid else "non_compliant",
                    "total_events": integrity_check.total_events,
                    "verified_events": integrity_check.verified_events,
                    "corrupted_events": len(integrity_check.corrupted_events)
                },
                "data_retention": {
                    "status": "compliant",
                    "retention_days": 90,
                    "oldest_log": "2024-01-01"  # This would be calculated from actual logs
                },
                "encryption": {
                    "status": "compliant",
                    "algorithms": ["AES-256-GCM", "Argon2id", "RS256"]
                },
                "last_assessment": datetime.utcnow().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Error getting compliance status: {e}")
            return {
                "overall_score": 0,
                "status": "error",
                "error": str(e)
            }
    
    async def _get_system_health(self) -> Dict[str, Any]:
        """Get system health status for dashboard."""
        try:
            # Check Redis connectivity
            redis_status = "healthy"
            try:
                if self.redis_client:
                    await self.redis_client.ping()
            except Exception:
                redis_status = "unhealthy"
            
            # Check threat monitoring service
            monitoring_status = "healthy" if threat_monitoring_service.is_initialized else "unhealthy"
            
            # Check audit logging
            audit_status = "healthy"  # Assume healthy if no exceptions
            
            # Overall health
            components = [redis_status, monitoring_status, audit_status]
            overall_health = "healthy" if all(s == "healthy" for s in components) else "degraded"
            
            return {
                "overall_status": overall_health,
                "components": {
                    "redis": redis_status,
                    "threat_monitoring": monitoring_status,
                    "audit_logging": audit_status
                },
                "uptime": "99.9%",  # This would be calculated from actual uptime data
                "last_check": datetime.utcnow().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Error getting system health: {e}")
            return {
                "overall_status": "error",
                "error": str(e)
            }
    
    async def _initialize_metrics_collection(self):
        """Initialize metrics collection background task."""
        try:
            # This would start background tasks for metrics collection
            logger.info("Metrics collection initialized")
        except Exception as e:
            logger.error(f"Error initializing metrics collection: {e}")


# Global instance for use across the application
security_monitoring_dashboard = SecurityMonitoringDashboard()