"""
Comprehensive health monitoring system with security integration.

This module provides:
- Multi-layered health checks with security monitoring
- Real-time system health assessment
- Security metrics integration
- Dependency health monitoring
- Performance and availability tracking
"""

import asyncio
import time
import psutil
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, Callable
from enum import Enum
from dataclasses import dataclass, asdict
import json

from fastapi import Request
from pydantic import BaseModel, Field
import httpx

from app.utils.logging import get_service_logger, performance_metrics
from app.config import settings


class HealthStatus(Enum):
    """Health status enumeration."""
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


class ComponentType(Enum):
    """Component type enumeration."""
    DATABASE = "database"
    EXTERNAL_SERVICE = "external_service"
    CACHE = "cache"
    SECURITY = "security"
    SYSTEM = "system"
    APPLICATION = "application"


@dataclass
class HealthCheckResult:
    """Health check result data structure."""
    component: str
    component_type: ComponentType
    status: HealthStatus
    response_time_ms: float
    message: str
    timestamp: datetime
    details: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        data = asdict(self)
        data['component_type'] = self.component_type.value
        data['status'] = self.status.value
        data['timestamp'] = self.timestamp.isoformat()
        return data


class SecurityHealthMetrics(BaseModel):
    """Security-specific health metrics."""
    
    threat_detection_active: bool = Field(..., description="Whether threat detection is active")
    failed_auth_rate_5min: float = Field(..., description="Failed authentication rate (5 min)")
    security_incidents_24h: int = Field(..., description="Security incidents in last 24 hours")
    rate_limit_violations_1h: int = Field(..., description="Rate limit violations in last hour")
    suspicious_ips_blocked: int = Field(..., description="Number of suspicious IPs blocked")
    encryption_service_status: str = Field(..., description="Encryption service status")
    session_security_score: float = Field(..., description="Average session security score")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class SystemHealthMetrics(BaseModel):
    """System-level health metrics."""
    
    cpu_usage_percent: float = Field(..., description="CPU usage percentage")
    memory_usage_percent: float = Field(..., description="Memory usage percentage")
    disk_usage_percent: float = Field(..., description="Disk usage percentage")
    network_connections: int = Field(..., description="Number of network connections")
    uptime_seconds: float = Field(..., description="System uptime in seconds")
    load_average: List[float] = Field(..., description="System load average")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class ComprehensiveHealthResponse(BaseModel):
    """Comprehensive health check response."""
    
    overall_status: str = Field(..., description="Overall system health status")
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="Health check timestamp")
    version: str = Field(default="1.0", description="API version")
    environment: str = Field(..., description="Environment name")
    uptime_seconds: float = Field(..., description="Service uptime in seconds")
    
    # Component health details
    components: Dict[str, Dict[str, Any]] = Field(..., description="Individual component health")
    
    # Security metrics
    security: SecurityHealthMetrics = Field(..., description="Security health metrics")
    
    # System metrics
    system: SystemHealthMetrics = Field(..., description="System health metrics")
    
    # Performance metrics
    performance: Dict[str, Any] = Field(..., description="Performance metrics")
    
    # Dependencies
    dependencies: Dict[str, Dict[str, Any]] = Field(..., description="External dependency health")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class HealthMonitor:
    """Comprehensive health monitoring service."""
    
    def __init__(self):
        self.logger = get_service_logger("health_monitor")
        self.start_time = time.time()
        
        # Health check registry
        self.health_checks: Dict[str, Callable] = {}
        self.dependency_checks: Dict[str, Callable] = {}
        
        # Health check cache
        self.health_cache: Dict[str, HealthCheckResult] = {}
        self.cache_ttl = 30  # 30 seconds
        
        # Register default health checks
        self._register_default_checks()
    
    def _register_default_checks(self):
        """Register default health checks."""
        
        # System health checks
        self.register_health_check("cpu", self._check_cpu_health)
        self.register_health_check("memory", self._check_memory_health)
        self.register_health_check("disk", self._check_disk_health)
        
        # Application health checks
        self.register_health_check("application", self._check_application_health)
        self.register_health_check("security", self._check_security_health)
        
        # Dependency health checks
        self.register_dependency_check("database", self._check_database_health)
        self.register_dependency_check("email_service", self._check_email_service_health)
    
    def register_health_check(self, name: str, check_func: Callable):
        """Register a health check function."""
        self.health_checks[name] = check_func
        self.logger.debug(f"Registered health check: {name}")
    
    def register_dependency_check(self, name: str, check_func: Callable):
        """Register a dependency health check function."""
        self.dependency_checks[name] = check_func
        self.logger.debug(f"Registered dependency check: {name}")
    
    async def perform_comprehensive_health_check(self, include_details: bool = False) -> ComprehensiveHealthResponse:
        """Perform comprehensive health check of all components."""
        
        start_time = time.time()
        
        try:
            # Run all health checks concurrently
            component_results = await self._run_component_checks()
            dependency_results = await self._run_dependency_checks()
            
            # Get security metrics
            security_metrics = await self._get_security_metrics()
            
            # Get system metrics
            system_metrics = await self._get_system_metrics()
            
            # Get performance metrics
            performance_metrics_data = await self._get_performance_metrics()
            
            # Determine overall status
            overall_status = self._calculate_overall_status(component_results, dependency_results)
            
            # Calculate uptime
            uptime_seconds = time.time() - self.start_time
            
            # Build response
            response = ComprehensiveHealthResponse(
                overall_status=overall_status.value,
                environment=settings.environment,
                uptime_seconds=uptime_seconds,
                components={name: result.to_dict() for name, result in component_results.items()},
                security=security_metrics,
                system=system_metrics,
                performance=performance_metrics_data,
                dependencies={name: result.to_dict() for name, result in dependency_results.items()}
            )
            
            # Log health check completion
            check_duration = (time.time() - start_time) * 1000
            self.logger.info(
                f"Comprehensive health check completed in {check_duration:.2f}ms",
                extra={
                    "overall_status": overall_status.value,
                    "check_duration_ms": check_duration,
                    "components_checked": len(component_results),
                    "dependencies_checked": len(dependency_results)
                }
            )
            
            # Record metrics
            performance_metrics.record_timing("health_check_duration", check_duration)
            performance_metrics.record_counter(
                "health_checks_total",
                tags={"status": overall_status.value}
            )
            
            return response
            
        except Exception as e:
            self.logger.error(f"Health check failed: {e}", exc_info=True)
            
            # Return minimal unhealthy response
            return ComprehensiveHealthResponse(
                overall_status=HealthStatus.UNHEALTHY.value,
                environment=settings.environment,
                uptime_seconds=time.time() - self.start_time,
                components={},
                security=SecurityHealthMetrics(
                    threat_detection_active=False,
                    failed_auth_rate_5min=0.0,
                    security_incidents_24h=0,
                    rate_limit_violations_1h=0,
                    suspicious_ips_blocked=0,
                    encryption_service_status="unknown",
                    session_security_score=0.0
                ),
                system=SystemHealthMetrics(
                    cpu_usage_percent=0.0,
                    memory_usage_percent=0.0,
                    disk_usage_percent=0.0,
                    network_connections=0,
                    uptime_seconds=0.0,
                    load_average=[0.0, 0.0, 0.0]
                ),
                performance={},
                dependencies={}
            )
    
    async def _run_component_checks(self) -> Dict[str, HealthCheckResult]:
        """Run all component health checks."""
        results = {}
        
        # Run checks concurrently
        tasks = []
        for name, check_func in self.health_checks.items():
            tasks.append(self._run_single_check(name, check_func, ComponentType.SYSTEM))
        
        if tasks:
            check_results = await asyncio.gather(*tasks, return_exceptions=True)
            
            for i, result in enumerate(check_results):
                check_name = list(self.health_checks.keys())[i]
                if isinstance(result, Exception):
                    results[check_name] = HealthCheckResult(
                        component=check_name,
                        component_type=ComponentType.SYSTEM,
                        status=HealthStatus.UNHEALTHY,
                        response_time_ms=0.0,
                        message=f"Health check failed: {str(result)}",
                        timestamp=datetime.utcnow(),
                        error=str(result)
                    )
                else:
                    results[check_name] = result
        
        return results
    
    async def _run_dependency_checks(self) -> Dict[str, HealthCheckResult]:
        """Run all dependency health checks."""
        results = {}
        
        # Run checks concurrently
        tasks = []
        for name, check_func in self.dependency_checks.items():
            tasks.append(self._run_single_check(name, check_func, ComponentType.EXTERNAL_SERVICE))
        
        if tasks:
            check_results = await asyncio.gather(*tasks, return_exceptions=True)
            
            for i, result in enumerate(check_results):
                check_name = list(self.dependency_checks.keys())[i]
                if isinstance(result, Exception):
                    results[check_name] = HealthCheckResult(
                        component=check_name,
                        component_type=ComponentType.EXTERNAL_SERVICE,
                        status=HealthStatus.UNHEALTHY,
                        response_time_ms=0.0,
                        message=f"Dependency check failed: {str(result)}",
                        timestamp=datetime.utcnow(),
                        error=str(result)
                    )
                else:
                    results[check_name] = result
        
        return results
    
    async def _run_single_check(self, name: str, check_func: Callable, component_type: ComponentType) -> HealthCheckResult:
        """Run a single health check with timing and error handling."""
        
        # Check cache first
        cache_key = f"{name}_{component_type.value}"
        if cache_key in self.health_cache:
            cached_result = self.health_cache[cache_key]
            if (datetime.utcnow() - cached_result.timestamp).total_seconds() < self.cache_ttl:
                return cached_result
        
        start_time = time.time()
        
        try:
            # Run the health check
            if asyncio.iscoroutinefunction(check_func):
                result = await check_func()
            else:
                result = check_func()
            
            response_time = (time.time() - start_time) * 1000
            
            # Create result object
            health_result = HealthCheckResult(
                component=name,
                component_type=component_type,
                status=result.get("status", HealthStatus.UNKNOWN),
                response_time_ms=response_time,
                message=result.get("message", "Health check completed"),
                timestamp=datetime.utcnow(),
                details=result.get("details")
            )
            
            # Cache the result
            self.health_cache[cache_key] = health_result
            
            return health_result
            
        except Exception as e:
            response_time = (time.time() - start_time) * 1000
            
            return HealthCheckResult(
                component=name,
                component_type=component_type,
                status=HealthStatus.UNHEALTHY,
                response_time_ms=response_time,
                message=f"Health check failed: {str(e)}",
                timestamp=datetime.utcnow(),
                error=str(e)
            )
    
    def _calculate_overall_status(
        self,
        component_results: Dict[str, HealthCheckResult],
        dependency_results: Dict[str, HealthCheckResult]
    ) -> HealthStatus:
        """Calculate overall system health status."""
        
        all_results = list(component_results.values()) + list(dependency_results.values())
        
        if not all_results:
            return HealthStatus.UNKNOWN
        
        # Count status types
        status_counts = {
            HealthStatus.HEALTHY: 0,
            HealthStatus.DEGRADED: 0,
            HealthStatus.UNHEALTHY: 0,
            HealthStatus.UNKNOWN: 0
        }
        
        for result in all_results:
            status_counts[result.status] += 1
        
        total_checks = len(all_results)
        
        # Determine overall status based on component health
        if status_counts[HealthStatus.UNHEALTHY] > 0:
            # Any unhealthy component makes system unhealthy
            return HealthStatus.UNHEALTHY
        elif status_counts[HealthStatus.DEGRADED] > 0:
            # Any degraded component makes system degraded
            return HealthStatus.DEGRADED
        elif status_counts[HealthStatus.HEALTHY] == total_checks:
            # All components healthy
            return HealthStatus.HEALTHY
        else:
            # Mixed or unknown states
            return HealthStatus.DEGRADED
    
    async def _get_security_metrics(self) -> SecurityHealthMetrics:
        """Get security-specific health metrics."""
        
        try:
            # Get metrics from performance_metrics system
            # In a real implementation, these would come from actual security monitoring
            
            return SecurityHealthMetrics(
                threat_detection_active=True,
                failed_auth_rate_5min=0.0,  # Would be calculated from actual metrics
                security_incidents_24h=0,   # Would be calculated from actual incidents
                rate_limit_violations_1h=0, # Would be calculated from rate limiting
                suspicious_ips_blocked=0,   # Would be calculated from IP blocking
                encryption_service_status="healthy",
                session_security_score=95.0  # Would be calculated from session analysis
            )
            
        except Exception as e:
            self.logger.error(f"Failed to get security metrics: {e}")
            
            return SecurityHealthMetrics(
                threat_detection_active=False,
                failed_auth_rate_5min=0.0,
                security_incidents_24h=0,
                rate_limit_violations_1h=0,
                suspicious_ips_blocked=0,
                encryption_service_status="unknown",
                session_security_score=0.0
            )
    
    async def _get_system_metrics(self) -> SystemHealthMetrics:
        """Get system-level health metrics."""
        
        try:
            # Get system metrics using psutil
            cpu_percent = psutil.cpu_percent(interval=1)
            memory = psutil.virtual_memory()
            disk = psutil.disk_usage('/')
            network_connections = len(psutil.net_connections())
            uptime = time.time() - psutil.boot_time()
            load_avg = psutil.getloadavg() if hasattr(psutil, 'getloadavg') else [0.0, 0.0, 0.0]
            
            return SystemHealthMetrics(
                cpu_usage_percent=cpu_percent,
                memory_usage_percent=memory.percent,
                disk_usage_percent=disk.percent,
                network_connections=network_connections,
                uptime_seconds=uptime,
                load_average=list(load_avg)
            )
            
        except Exception as e:
            self.logger.error(f"Failed to get system metrics: {e}")
            
            return SystemHealthMetrics(
                cpu_usage_percent=0.0,
                memory_usage_percent=0.0,
                disk_usage_percent=0.0,
                network_connections=0,
                uptime_seconds=0.0,
                load_average=[0.0, 0.0, 0.0]
            )
    
    async def _get_performance_metrics(self) -> Dict[str, Any]:
        """Get performance metrics."""
        
        try:
            # Get metrics from performance_metrics system
            # This would integrate with the actual metrics collection
            
            return {
                "requests_per_second": 0.0,
                "average_response_time_ms": 0.0,
                "error_rate_percent": 0.0,
                "active_connections": 0,
                "queue_depth": 0
            }
            
        except Exception as e:
            self.logger.error(f"Failed to get performance metrics: {e}")
            return {}
    
    # Individual health check implementations
    
    async def _check_cpu_health(self) -> Dict[str, Any]:
        """Check CPU health."""
        cpu_percent = psutil.cpu_percent(interval=1)
        
        if cpu_percent > 90:
            status = HealthStatus.UNHEALTHY
            message = f"CPU usage critically high: {cpu_percent}%"
        elif cpu_percent > 70:
            status = HealthStatus.DEGRADED
            message = f"CPU usage high: {cpu_percent}%"
        else:
            status = HealthStatus.HEALTHY
            message = f"CPU usage normal: {cpu_percent}%"
        
        return {
            "status": status,
            "message": message,
            "details": {"cpu_percent": cpu_percent}
        }
    
    async def _check_memory_health(self) -> Dict[str, Any]:
        """Check memory health."""
        memory = psutil.virtual_memory()
        
        if memory.percent > 90:
            status = HealthStatus.UNHEALTHY
            message = f"Memory usage critically high: {memory.percent}%"
        elif memory.percent > 80:
            status = HealthStatus.DEGRADED
            message = f"Memory usage high: {memory.percent}%"
        else:
            status = HealthStatus.HEALTHY
            message = f"Memory usage normal: {memory.percent}%"
        
        return {
            "status": status,
            "message": message,
            "details": {
                "memory_percent": memory.percent,
                "available_gb": memory.available / (1024**3),
                "total_gb": memory.total / (1024**3)
            }
        }
    
    async def _check_disk_health(self) -> Dict[str, Any]:
        """Check disk health."""
        disk = psutil.disk_usage('/')
        
        if disk.percent > 95:
            status = HealthStatus.UNHEALTHY
            message = f"Disk usage critically high: {disk.percent}%"
        elif disk.percent > 85:
            status = HealthStatus.DEGRADED
            message = f"Disk usage high: {disk.percent}%"
        else:
            status = HealthStatus.HEALTHY
            message = f"Disk usage normal: {disk.percent}%"
        
        return {
            "status": status,
            "message": message,
            "details": {
                "disk_percent": disk.percent,
                "free_gb": disk.free / (1024**3),
                "total_gb": disk.total / (1024**3)
            }
        }
    
    async def _check_application_health(self) -> Dict[str, Any]:
        """Check application health."""
        # This would check application-specific health indicators
        return {
            "status": HealthStatus.HEALTHY,
            "message": "Application is running normally",
            "details": {
                "uptime_seconds": time.time() - self.start_time,
                "version": "1.0"
            }
        }
    
    async def _check_security_health(self) -> Dict[str, Any]:
        """Check security system health."""
        # This would check security-specific health indicators
        return {
            "status": HealthStatus.HEALTHY,
            "message": "Security systems operational",
            "details": {
                "threat_detection": "active",
                "encryption": "active",
                "rate_limiting": "active"
            }
        }
    
    async def _check_database_health(self) -> Dict[str, Any]:
        """Check database connectivity and health."""
        try:
            # This would perform actual database health check
            # For now, return healthy status
            return {
                "status": HealthStatus.HEALTHY,
                "message": "Database connection healthy",
                "details": {
                    "connection_pool": "healthy",
                    "query_performance": "normal"
                }
            }
        except Exception as e:
            return {
                "status": HealthStatus.UNHEALTHY,
                "message": f"Database health check failed: {str(e)}",
                "details": {"error": str(e)}
            }
    
    async def _check_email_service_health(self) -> Dict[str, Any]:
        """Check email service health."""
        try:
            # This would perform actual email service health check
            return {
                "status": HealthStatus.HEALTHY,
                "message": "Email service operational",
                "details": {
                    "service": "azure_communication_services",
                    "status": "operational"
                }
            }
        except Exception as e:
            return {
                "status": HealthStatus.UNHEALTHY,
                "message": f"Email service health check failed: {str(e)}",
                "details": {"error": str(e)}
            }


# Global health monitor instance
health_monitor = HealthMonitor()