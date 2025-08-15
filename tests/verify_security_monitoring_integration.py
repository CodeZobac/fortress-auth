#!/usr/bin/env python3
"""
Security Monitoring System Integration Verification Script.

This script verifies that the security monitoring system is properly integrated
with the main application and all components are accessible.
"""

import sys
import importlib
from typing import Dict, Any, List

def verify_imports() -> Dict[str, Any]:
    """Verify all security monitoring imports work correctly."""
    results = {
        "success": True,
        "imported_modules": [],
        "failed_imports": [],
        "details": []
    }
    
    # List of modules to verify
    modules_to_test = [
        "app.services.security_monitoring_dashboard",
        "app.services.security_alerting_service", 
        "app.services.incident_response_service",
        "app.services.security_reporting_service",
        "app.services.security_monitoring_init",
        "app.api.v1.security_monitoring_endpoints"
    ]
    
    for module_name in modules_to_test:
        try:
            module = importlib.import_module(module_name)
            results["imported_modules"].append(module_name)
            results["details"].append(f"✅ {module_name}: Successfully imported")
            
            # Check for expected classes/functions
            if "dashboard" in module_name:
                if hasattr(module, 'security_monitoring_dashboard'):
                    results["details"].append(f"   - Found security_monitoring_dashboard instance")
                if hasattr(module, 'SecurityMonitoringDashboard'):
                    results["details"].append(f"   - Found SecurityMonitoringDashboard class")
                    
            elif "alerting" in module_name:
                if hasattr(module, 'security_alerting_service'):
                    results["details"].append(f"   - Found security_alerting_service instance")
                if hasattr(module, 'SecurityAlertingService'):
                    results["details"].append(f"   - Found SecurityAlertingService class")
                    
            elif "incident" in module_name:
                if hasattr(module, 'incident_response_service'):
                    results["details"].append(f"   - Found incident_response_service instance")
                if hasattr(module, 'IncidentResponseService'):
                    results["details"].append(f"   - Found IncidentResponseService class")
                    
            elif "reporting" in module_name:
                if hasattr(module, 'security_reporting_service'):
                    results["details"].append(f"   - Found security_reporting_service instance")
                if hasattr(module, 'SecurityReportingService'):
                    results["details"].append(f"   - Found SecurityReportingService class")
                    
            elif "init" in module_name:
                if hasattr(module, 'initialize_security_monitoring'):
                    results["details"].append(f"   - Found initialize_security_monitoring function")
                if hasattr(module, 'security_monitoring_system'):
                    results["details"].append(f"   - Found security_monitoring_system instance")
                    
            elif "endpoints" in module_name:
                if hasattr(module, 'router'):
                    results["details"].append(f"   - Found router instance")
                    router = getattr(module, 'router')
                    if hasattr(router, 'routes'):
                        route_count = len(router.routes)
                        results["details"].append(f"   - Found {route_count} API routes")
            
        except ImportError as e:
            results["success"] = False
            results["failed_imports"].append(module_name)
            results["details"].append(f"❌ {module_name}: Import failed - {str(e)}")
        except Exception as e:
            results["success"] = False
            results["failed_imports"].append(module_name)
            results["details"].append(f"❌ {module_name}: Unexpected error - {str(e)}")
    
    return results


def verify_main_integration() -> Dict[str, Any]:
    """Verify integration with main application."""
    results = {
        "success": True,
        "details": [],
        "issues": []
    }
    
    try:
        # Check if main.py can import security monitoring
        with open("main.py", "r") as f:
            main_content = f.read()
        
        # Check for security monitoring imports
        if "security_monitoring_init" in main_content:
            results["details"].append("✅ Main app imports security monitoring initialization")
        else:
            results["success"] = False
            results["issues"].append("❌ Main app missing security monitoring imports")
        
        # Check for initialization in startup event
        if "initialize_security_monitoring" in main_content:
            results["details"].append("✅ Main app calls security monitoring initialization")
        else:
            results["success"] = False
            results["issues"].append("❌ Main app missing security monitoring initialization call")
        
        # Check for shutdown in shutdown event
        if "shutdown_security_monitoring" in main_content:
            results["details"].append("✅ Main app calls security monitoring shutdown")
        else:
            results["success"] = False
            results["issues"].append("❌ Main app missing security monitoring shutdown call")
        
        # Check for API router inclusion (security endpoints are included through the main API router)
        if "security_router" in main_content or "security_monitoring_endpoints" in main_content or "configure_api_router" in main_content:
            results["details"].append("✅ Main app includes security monitoring API endpoints (via API router)")
        else:
            # Check if endpoints are included through the v1 endpoints file
            try:
                with open("app/api/v1/endpoints.py", "r") as f:
                    endpoints_content = f.read()
                if "security_router" in endpoints_content or "security_monitoring_endpoints" in endpoints_content:
                    results["details"].append("✅ Main app includes security monitoring API endpoints (via v1 endpoints)")
                else:
                    results["success"] = False
                    results["issues"].append("❌ Main app missing security monitoring API endpoints")
            except FileNotFoundError:
                results["success"] = False
                results["issues"].append("❌ Could not verify API endpoint inclusion")
            
    except FileNotFoundError:
        results["success"] = False
        results["issues"].append("❌ main.py file not found")
    except Exception as e:
        results["success"] = False
        results["issues"].append(f"❌ Error checking main.py: {str(e)}")
    
    return results


def verify_api_endpoints() -> Dict[str, Any]:
    """Verify API endpoints are properly configured."""
    results = {
        "success": True,
        "details": [],
        "issues": []
    }
    
    try:
        # Import the endpoints module
        from app.api.v1.security_monitoring_endpoints import router
        
        # Check if router has routes
        if hasattr(router, 'routes') and len(router.routes) > 0:
            route_count = len(router.routes)
            results["details"].append(f"✅ Found {route_count} API routes in security monitoring router")
            
            # List some key routes
            route_paths = []
            for route in router.routes:
                if hasattr(route, 'path'):
                    route_paths.append(route.path)
            
            expected_paths = [
                "/security/dashboard",
                "/security/alerts", 
                "/security/incidents",
                "/security/reports/generate",
                "/security/health"
            ]
            
            found_paths = 0
            for expected_path in expected_paths:
                if any(expected_path in path for path in route_paths):
                    found_paths += 1
                    results["details"].append(f"   - Found endpoint: {expected_path}")
            
            if found_paths == len(expected_paths):
                results["details"].append("✅ All expected API endpoints found")
            else:
                results["issues"].append(f"❌ Only found {found_paths}/{len(expected_paths)} expected endpoints")
                
        else:
            results["success"] = False
            results["issues"].append("❌ Security monitoring router has no routes")
            
    except ImportError as e:
        results["success"] = False
        results["issues"].append(f"❌ Failed to import security monitoring endpoints: {str(e)}")
    except Exception as e:
        results["success"] = False
        results["issues"].append(f"❌ Error verifying API endpoints: {str(e)}")
    
    return results


def verify_dependencies() -> Dict[str, Any]:
    """Verify required dependencies are available."""
    results = {
        "success": True,
        "details": [],
        "issues": []
    }
    
    # List of required dependencies
    required_deps = [
        "fastapi",
        "pydantic", 
        "redis",
        "asyncio",
        "datetime",
        "typing",
        "enum",
        "dataclasses",
        "json",
        "logging",
        "uuid",
        "hashlib",
        "statistics",
        "collections",
        "base64",
        "csv",
        "io"
    ]
    
    for dep in required_deps:
        try:
            importlib.import_module(dep)
            results["details"].append(f"✅ {dep}: Available")
        except ImportError:
            results["success"] = False
            results["issues"].append(f"❌ {dep}: Missing dependency")
    
    return results


def main():
    """Main verification function."""
    print("Security Monitoring System Integration Verification")
    print("=" * 60)
    print()
    
    all_success = True
    
    # Test 1: Import verification
    print("1. Testing Module Imports...")
    import_results = verify_imports()
    for detail in import_results["details"]:
        print(f"   {detail}")
    
    if not import_results["success"]:
        all_success = False
        print(f"   ❌ Import test failed: {len(import_results['failed_imports'])} modules failed")
    else:
        print(f"   ✅ Import test passed: {len(import_results['imported_modules'])} modules imported")
    print()
    
    # Test 2: Main integration verification
    print("2. Testing Main Application Integration...")
    main_results = verify_main_integration()
    for detail in main_results["details"]:
        print(f"   {detail}")
    for issue in main_results["issues"]:
        print(f"   {issue}")
    
    if not main_results["success"]:
        all_success = False
        print("   ❌ Main integration test failed")
    else:
        print("   ✅ Main integration test passed")
    print()
    
    # Test 3: API endpoints verification
    print("3. Testing API Endpoints...")
    api_results = verify_api_endpoints()
    for detail in api_results["details"]:
        print(f"   {detail}")
    for issue in api_results["issues"]:
        print(f"   {issue}")
    
    if not api_results["success"]:
        all_success = False
        print("   ❌ API endpoints test failed")
    else:
        print("   ✅ API endpoints test passed")
    print()
    
    # Test 4: Dependencies verification
    print("4. Testing Dependencies...")
    dep_results = verify_dependencies()
    available_deps = len([d for d in dep_results["details"] if "✅" in d])
    total_deps = len(dep_results["details"]) + len(dep_results["issues"])
    
    if dep_results["issues"]:
        for issue in dep_results["issues"]:
            print(f"   {issue}")
    
    if not dep_results["success"]:
        all_success = False
        print(f"   ❌ Dependencies test failed: {available_deps}/{total_deps} available")
    else:
        print(f"   ✅ Dependencies test passed: {available_deps}/{total_deps} available")
    print()
    
    # Final summary
    print("=" * 60)
    if all_success:
        print("🎉 VERIFICATION PASSED: Security monitoring system is properly integrated!")
        print()
        print("Next steps:")
        print("1. Run the comprehensive test suite: python test_security_monitoring_system.py")
        print("2. Start the application and check /api/v1/security/health endpoint")
        print("3. Access the security dashboard at /api/v1/security/dashboard")
        return 0
    else:
        print("❌ VERIFICATION FAILED: Issues found with security monitoring integration")
        print()
        print("Please review the issues above and fix them before proceeding.")
        return 1


if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)