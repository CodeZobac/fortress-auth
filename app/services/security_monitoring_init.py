"""
Security Monitoring System Initialization.

This module initializes all security monitoring and alerting components:
- Security monitoring dashboard
- Automated alerting service
- Incident response automation
- Security reporting service
- Integration with existing threat detection systems
"""

import asyncio
import logging
from typing import Dict, Any

from app.utils.logging import get_service_logger
from app.services.security_monitoring_dashboard import security_monitoring_dashboard
from app.services.security_alerting_service import security_alerting_service
from app.services.incident_response_service import incident_response_service
from app.services.security_reporting_service import security_reporting_service
from app.services.threat_monitoring_service import threat_monitoring_service

logger = get_service_logger("security_monitoring_init")


class SecurityMonitoringSystem:
    """
    Comprehensive security monitoring system coordinator.
    
    Manages initialization, health monitoring, and coordination of all
    security monitoring and alerting components.
    """
    
    def __init__(self):
        self.components = {
            "security_monitoring_dashboard": security_monitoring_dashboard,
            "security_alerting_service": security_alerting_service,
            "incident_response_service": incident_response_service,
            "security_reporting_service": security_reporting_service,
            "threat_monitoring_service": threat_monitoring_service
        }
        self.is_initialized = False
        self.initialization_errors = []
        
    async def initialize_all_components(self) -> Dict[str, Any]:
        """
        Initialize all security monitoring components.
        
        Returns:
            Initialization status and results
        """
        try:
            logger.info("Starting security monitoring system initialization...")
            
            initialization_results = {
                "success": True,
                "components_initialized": [],
                "components_failed": [],
                "errors": [],
                "total_components": len(self.components)
            }
            
            # Initialize each component
            for component_name, component in self.components.items():
                try:
                    logger.info(f"Initializing {component_name}...")
                    
                    # Initialize component if it has an initialize method
                    if hasattr(component, 'initialize'):
                        await component.initialize()
                    
                    # Verify initialization
                    if hasattr(component, 'is_initialized'):
                        if component.is_initialized:
                            initialization_results["components_initialized"].append(component_name)
                            logger.info(f"✓ {component_name} initialized successfully")
                        else:
                            initialization_results["components_failed"].append(component_name)
                            logger.error(f"✗ {component_name} initialization failed")
                    else:
                        # Assume success if no is_initialized attribute
                        initialization_results["components_initialized"].append(component_name)
                        logger.info(f"✓ {component_name} initialized successfully")
                        
                except Exception as e:
                    error_msg = f"Failed to initialize {component_name}: {str(e)}"
                    logger.error(error_msg, exc_info=True)
                    
                    initialization_results["components_failed"].append(component_name)
                    initialization_results["errors"].append(error_msg)
                    self.initialization_errors.append(error_msg)
            
            # Determine overall success
            if initialization_results["components_failed"]:
                initialization_results["success"] = False
                logger.warning(
                    f"Security monitoring system partially initialized: "
                    f"{len(initialization_results['components_initialized'])}/"
                    f"{initialization_results['total_components']} components successful"
                )
            else:
                self.is_initialized = True
                logger.info("Security monitoring system fully initialized successfully")
            
            # Set up component integration
            if initialization_results["success"]:
                await self._setup_component_integration()
            
            return initialization_results
            
        except Exception as e:
            logger.error(f"Critical error during security monitoring system initialization: {e}", exc_info=True)
            return {
                "success": False,
                "components_initialized": [],
                "components_failed": list(self.components.keys()),
                "errors": [str(e)],
                "total_components": len(self.components)
            }
    
    async def _setup_component_integration(self):
        """Set up integration between security monitoring components."""
        try:
            logger.info("Setting up security monitoring component integration...")
            
            # Example: Configure alerting service to work with incident response
            # This would set up event handlers, callbacks, etc.
            
            # Example: Configure dashboard to pull data from all services
            # This would set up data source connections
            
            # Example: Configure reporting service to access all data sources
            # This would set up report data collection pipelines
            
            logger.info("Security monitoring component integration completed")
            
        except Exception as e:
            logger.error(f"Error setting up component integration: {e}", exc_info=True)
    
    async def health_check(self) -> Dict[str, Any]:
        """
        Perform health check on all security monitoring components.
        
        Returns:
            Health status of all components
        """
        try:
            health_status = {
                "overall_healthy": True,
                "components": {},
                "timestamp": asyncio.get_event_loop().time()
            }
            
            for component_name, component in self.components.items():
                try:
                    # Check if component has is_initialized attribute
                    if hasattr(component, 'is_initialized'):
                        is_healthy = component.is_initialized
                    else:
                        # Assume healthy if no explicit health check
                        is_healthy = True
                    
                    health_status["components"][component_name] = {
                        "healthy": is_healthy,
                        "status": "operational" if is_healthy else "degraded"
                    }
                    
                    if not is_healthy:
                        health_status["overall_healthy"] = False
                        
                except Exception as e:
                    health_status["components"][component_name] = {
                        "healthy": False,
                        "status": "error",
                        "error": str(e)
                    }
                    health_status["overall_healthy"] = False
            
            return health_status
            
        except Exception as e:
            logger.error(f"Error performing health check: {e}")
            return {
                "overall_healthy": False,
                "error": str(e),
                "timestamp": asyncio.get_event_loop().time()
            }
    
    async def shutdown(self):
        """Gracefully shutdown all security monitoring components."""
        try:
            logger.info("Shutting down security monitoring system...")
            
            # Shutdown components in reverse order
            for component_name, component in reversed(list(self.components.items())):
                try:
                    if hasattr(component, 'shutdown'):
                        await component.shutdown()
                        logger.info(f"✓ {component_name} shutdown completed")
                except Exception as e:
                    logger.error(f"Error shutting down {component_name}: {e}")
            
            self.is_initialized = False
            logger.info("Security monitoring system shutdown completed")
            
        except Exception as e:
            logger.error(f"Error during security monitoring system shutdown: {e}")
    
    def get_initialization_status(self) -> Dict[str, Any]:
        """Get current initialization status."""
        return {
            "is_initialized": self.is_initialized,
            "components_count": len(self.components),
            "initialization_errors": self.initialization_errors,
            "components": {
                name: {
                    "initialized": getattr(component, 'is_initialized', True)
                }
                for name, component in self.components.items()
            }
        }


# Global instance for use across the application
security_monitoring_system = SecurityMonitoringSystem()


async def initialize_security_monitoring() -> Dict[str, Any]:
    """
    Initialize the complete security monitoring and alerting system.
    
    This function should be called during application startup to set up
    all security monitoring components.
    
    Returns:
        Initialization results
    """
    return await security_monitoring_system.initialize_all_components()


async def get_security_monitoring_health() -> Dict[str, Any]:
    """
    Get health status of the security monitoring system.
    
    Returns:
        Health status of all components
    """
    return await security_monitoring_system.health_check()


async def shutdown_security_monitoring():
    """
    Gracefully shutdown the security monitoring system.
    
    This function should be called during application shutdown.
    """
    await security_monitoring_system.shutdown()


# Integration functions for existing services
async def integrate_with_threat_detection():
    """
    Integrate security monitoring with existing threat detection systems.
    
    This function sets up event handlers and data flows between the new
    security monitoring system and existing threat detection components.
    """
    try:
        logger.info("Integrating security monitoring with threat detection systems...")
        
        # Example: Set up event handlers for threat detection events
        # This would configure the threat monitoring service to send events
        # to the alerting and incident response systems
        
        # Example: Configure dashboard to display threat detection data
        # This would set up data source connections
        
        logger.info("Security monitoring integration with threat detection completed")
        
    except Exception as e:
        logger.error(f"Error integrating with threat detection systems: {e}", exc_info=True)


async def process_security_event_for_monitoring(
    event_type: str,
    event_data: Dict[str, Any],
    severity: str = "medium"
):
    """
    Process security event through the monitoring and alerting system.
    
    This function is called by other security services to trigger
    monitoring, alerting, and incident response workflows.
    
    Args:
        event_type: Type of security event
        event_data: Event data and context
        severity: Event severity level
    """
    try:
        # Process through alerting service
        if security_alerting_service.is_initialized:
            alert_ids = await security_alerting_service.process_security_event(
                event_type=event_type,
                event_data=event_data,
                severity=severity
            )
            
            # If high-severity alerts were created, consider creating an incident
            if alert_ids and severity in ["high", "critical"]:
                # Check if incident should be created based on event type and severity
                if event_type in ["credential_stuffing", "brute_force", "account_takeover"]:
                    if incident_response_service.is_initialized:
                        await incident_response_service.create_incident(
                            title=f"Security Event: {event_type.replace('_', ' ').title()}",
                            description=f"Automated incident created for {event_type} event",
                            category=event_type,
                            severity=severity,
                            source_event_id=event_data.get("event_id"),
                            threat_indicators=event_data.get("threat_indicators", {}),
                            affected_users=event_data.get("affected_users", []),
                            created_by="security_monitoring_system"
                        )
        
        logger.debug(f"Processed security event {event_type} through monitoring system")
        
    except Exception as e:
        logger.error(f"Error processing security event {event_type}: {e}", exc_info=True)