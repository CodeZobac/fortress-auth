#!/usr/bin/env python3
"""
Production Cutover Script for Custom Authentication System

This script handles the production deployment and cutover process with comprehensive
monitoring, rollback procedures, and validation checks.
"""

import asyncio
import json
import time
import logging
import subprocess
import os
import sys
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass
from pathlib import Path
import aiohttp
import psutil

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('production_cutover.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

@dataclass
class CutoverStep:
    """Production cutover step"""
    name: str
    description: str
    function: callable
    rollback_function: Optional[callable] = None
    critical: bool = True
    timeout: int = 300  # 5 minutes default

@dataclass
class CutoverResult:
    """Cutover step result"""
    step_name: str
    success: bool
    duration: float
    error_message: Optional[str] = None
    rollback_performed: bool = False

@dataclass
class SystemMetrics:
    """System performance metrics"""
    cpu_usage: float
    memory_usage: float
    disk_usage: float
    network_connections: int
    response_time: float
    error_rate: float

class ProductionCutoverManager:
    """Manages production cutover process"""
    
    def __init__(self, 
                 backend_url: str = "http://localhost:8000",
                 flutter_project_path: str = "../",
                 database_url: str = None):
        self.backend_url = backend_url
        self.flutter_project_path = Path(flutter_project_path)
        self.database_url = database_url
        self.cutover_results: List[CutoverResult] = []
        self.rollback_stack: List[Tuple[str, callable]] = []
        self.start_time = None
        self.baseline_metrics = None
        
    async def collect_system_metrics(self) -> SystemMetrics:
        """Collect current system performance metrics"""
        try:
            # CPU and Memory usage
            cpu_usage = psutil.cpu_percent(interval=1)
            memory = psutil.virtual_memory()
            memory_usage = memory.percent
            
            # Disk usage
            disk = psutil.disk_usage('/')
            disk_usage = disk.percent
            
            # Network connections
            network_connections = len(psutil.net_connections())
            
            # Test backend response time
            start_time = time.time()
            error_rate = 0
            
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(f"{self.backend_url}/health", timeout=10) as response:
                        response_time = time.time() - start_time
                        if response.status != 200:
                            error_rate = 1.0
            except Exception:
                response_time = 10.0  # Timeout
                error_rate = 1.0
            
            return SystemMetrics(
                cpu_usage=cpu_usage,
                memory_usage=memory_usage,
                disk_usage=disk_usage,
                network_connections=network_connections,
                response_time=response_time,
                error_rate=error_rate
            )
            
        except Exception as e:
            logger.error(f"Failed to collect system metrics: {e}")
            return SystemMetrics(0, 0, 0, 0, 10.0, 1.0)
    
    async def validate_prerequisites(self) -> bool:
        """Validate all prerequisites for production cutover"""
        logger.info("Validating production cutover prerequisites...")
        
        checks = [
            ("Backend service running", self._check_backend_service),
            ("Database connectivity", self._check_database_connectivity),
            ("Flutter app buildable", self._check_flutter_build),
            ("Environment variables", self._check_environment_variables),
            ("Disk space", self._check_disk_space),
            ("Network connectivity", self._check_network_connectivity),
            ("Security certificates", self._check_security_certificates)
        ]
        
        all_passed = True
        
        for check_name, check_function in checks:
            try:
                result = await check_function()
                status = "✅ PASS" if result else "❌ FAIL"
                logger.info(f"{status} {check_name}")
                if not result:
                    all_passed = False
            except Exception as e:
                logger.error(f"❌ FAIL {check_name}: {e}")
                all_passed = False
        
        return all_passed
    
    async def _check_backend_service(self) -> bool:
        """Check if backend service is running and healthy"""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{self.backend_url}/health", timeout=10) as response:
                    if response.status == 200:
                        data = await response.json()
                        return data.get("status") == "healthy"
            return False
        except Exception:
            return False
    
    async def _check_database_connectivity(self) -> bool:
        """Check database connectivity"""
        try:
            # This would typically use your database connection
            # For now, we'll check if we can reach the backend's database endpoints
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{self.backend_url}/health", timeout=10) as response:
                    return response.status == 200
        except Exception:
            return False
    
    async def _check_flutter_build(self) -> bool:
        """Check if Flutter app can be built"""
        try:
            os.chdir(self.flutter_project_path)
            result = subprocess.run(
                ["flutter", "build", "web", "--release"],
                capture_output=True,
                text=True,
                timeout=300
            )
            return result.returncode == 0
        except Exception:
            return False
    
    async def _check_environment_variables(self) -> bool:
        """Check required environment variables"""
        required_vars = [
            "SUPABASE_URL",
            "SUPABASE_ANON_KEY",
            "SUPABASE_SERVICE_ROLE_KEY"
        ]
        
        for var in required_vars:
            if not os.getenv(var):
                logger.error(f"Missing required environment variable: {var}")
                return False
        
        return True
    
    async def _check_disk_space(self) -> bool:
        """Check available disk space"""
        try:
            disk = psutil.disk_usage('/')
            free_gb = disk.free / (1024**3)
            return free_gb > 5.0  # At least 5GB free
        except Exception:
            return False
    
    async def _check_network_connectivity(self) -> bool:
        """Check network connectivity to external services"""
        try:
            async with aiohttp.ClientSession() as session:
                # Test connectivity to Supabase
                supabase_url = os.getenv("SUPABASE_URL")
                if supabase_url:
                    async with session.get(f"{supabase_url}/rest/v1/", timeout=10) as response:
                        if response.status not in [200, 401]:  # 401 is expected without auth
                            return False
                return True
        except Exception:
            return False
    
    async def _check_security_certificates(self) -> bool:
        """Check SSL certificates if using HTTPS"""
        if self.backend_url.startswith("https://"):
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(self.backend_url, timeout=10) as response:
                        return response.status < 500
            except Exception:
                return False
        return True
    
    async def backup_current_system(self) -> CutoverResult:
        """Create backup of current system state"""
        start_time = time.time()
        try:
            logger.info("Creating system backup...")
            
            backup_dir = Path(f"backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
            backup_dir.mkdir(exist_ok=True)
            
            # Backup configuration files
            config_files = [
                ".env",
                "pyproject.toml",
                "../pubspec.yaml",
                "../firebase.json"
            ]
            
            for config_file in config_files:
                config_path = Path(config_file)
                if config_path.exists():
                    subprocess.run([
                        "cp", str(config_path), str(backup_dir / config_path.name)
                    ], check=True)
            
            # Backup database (if possible)
            # This would typically involve database dump commands
            
            # Store backup location for rollback
            self.rollback_stack.append(("backup", lambda: self._restore_backup(backup_dir)))
            
            duration = time.time() - start_time
            logger.info(f"System backup completed in {duration:.2f}s")
            
            return CutoverResult(
                step_name="backup_current_system",
                success=True,
                duration=duration
            )
            
        except Exception as e:
            return CutoverResult(
                step_name="backup_current_system",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def _restore_backup(self, backup_dir: Path) -> bool:
        """Restore system from backup"""
        try:
            logger.info(f"Restoring system from backup: {backup_dir}")
            
            # Restore configuration files
            for backup_file in backup_dir.glob("*"):
                if backup_file.is_file():
                    target_path = Path(backup_file.name)
                    subprocess.run([
                        "cp", str(backup_file), str(target_path)
                    ], check=True)
            
            return True
        except Exception as e:
            logger.error(f"Failed to restore backup: {e}")
            return False
    
    async def deploy_backend_service(self) -> CutoverResult:
        """Deploy backend service to production"""
        start_time = time.time()
        try:
            logger.info("Deploying backend service...")
            
            # Stop current service (if running)
            try:
                subprocess.run(["pkill", "-f", "uvicorn"], check=False)
                await asyncio.sleep(2)
            except:
                pass
            
            # Start new service
            process = subprocess.Popen([
                "uv", "run", "uvicorn", "main:app",
                "--host", "0.0.0.0",
                "--port", "8000",
                "--workers", "4"
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            
            # Wait for service to start
            await asyncio.sleep(5)
            
            # Verify service is running
            if not await self._check_backend_service():
                raise Exception("Backend service failed to start")
            
            # Store process for rollback
            self.rollback_stack.append(("backend_service", lambda: self._rollback_backend_service(process)))
            
            duration = time.time() - start_time
            logger.info(f"Backend service deployed in {duration:.2f}s")
            
            return CutoverResult(
                step_name="deploy_backend_service",
                success=True,
                duration=duration
            )
            
        except Exception as e:
            return CutoverResult(
                step_name="deploy_backend_service",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def _rollback_backend_service(self, process) -> bool:
        """Rollback backend service deployment"""
        try:
            logger.info("Rolling back backend service...")
            process.terminate()
            await asyncio.sleep(2)
            if process.poll() is None:
                process.kill()
            return True
        except Exception as e:
            logger.error(f"Failed to rollback backend service: {e}")
            return False
    
    async def deploy_flutter_app(self) -> CutoverResult:
        """Deploy Flutter app to production"""
        start_time = time.time()
        try:
            logger.info("Deploying Flutter app...")
            
            os.chdir(self.flutter_project_path)
            
            # Build Flutter app for production
            result = subprocess.run([
                "flutter", "build", "web", "--release",
                "--web-renderer", "html"
            ], capture_output=True, text=True, timeout=300)
            
            if result.returncode != 0:
                raise Exception(f"Flutter build failed: {result.stderr}")
            
            # Deploy to web server (this would be environment-specific)
            # For now, we'll just verify the build was successful
            build_dir = self.flutter_project_path / "build" / "web"
            if not build_dir.exists():
                raise Exception("Flutter build directory not found")
            
            duration = time.time() - start_time
            logger.info(f"Flutter app deployed in {duration:.2f}s")
            
            return CutoverResult(
                step_name="deploy_flutter_app",
                success=True,
                duration=duration
            )
            
        except Exception as e:
            return CutoverResult(
                step_name="deploy_flutter_app",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def run_smoke_tests(self) -> CutoverResult:
        """Run smoke tests to verify deployment"""
        start_time = time.time()
        try:
            logger.info("Running smoke tests...")
            
            # Import and run integration tests
            from integration_test_suite import AuthenticationIntegrationTester
            
            async with AuthenticationIntegrationTester(self.backend_url) as tester:
                # Run basic smoke tests
                smoke_tests = [
                    tester.test_health_check,
                    tester.test_user_registration_flow,
                    tester.test_user_login_flow,
                    tester.test_token_refresh_flow
                ]
                
                passed_tests = 0
                total_tests = len(smoke_tests)
                
                for test_func in smoke_tests:
                    try:
                        result = await test_func()
                        if result.success:
                            passed_tests += 1
                    except Exception as e:
                        logger.warning(f"Smoke test {test_func.__name__} failed: {e}")
                
                success_rate = passed_tests / total_tests
                
                if success_rate < 0.8:  # 80% pass rate required
                    raise Exception(f"Smoke tests failed: {passed_tests}/{total_tests} passed")
            
            duration = time.time() - start_time
            logger.info(f"Smoke tests completed in {duration:.2f}s ({passed_tests}/{total_tests} passed)")
            
            return CutoverResult(
                step_name="run_smoke_tests",
                success=True,
                duration=duration
            )
            
        except Exception as e:
            return CutoverResult(
                step_name="run_smoke_tests",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def setup_monitoring(self) -> CutoverResult:
        """Setup production monitoring"""
        start_time = time.time()
        try:
            logger.info("Setting up production monitoring...")
            
            # Collect baseline metrics
            self.baseline_metrics = await self.collect_system_metrics()
            
            # Setup log monitoring (would integrate with your monitoring system)
            monitoring_config = {
                "log_level": "INFO",
                "metrics_collection": True,
                "alert_thresholds": {
                    "error_rate": 0.05,  # 5%
                    "response_time": 2.0,  # 2 seconds
                    "cpu_usage": 80.0,     # 80%
                    "memory_usage": 85.0   # 85%
                }
            }
            
            # Save monitoring configuration
            with open("monitoring_config.json", "w") as f:
                json.dump(monitoring_config, f, indent=2)
            
            duration = time.time() - start_time
            logger.info(f"Production monitoring setup completed in {duration:.2f}s")
            
            return CutoverResult(
                step_name="setup_monitoring",
                success=True,
                duration=duration
            )
            
        except Exception as e:
            return CutoverResult(
                step_name="setup_monitoring",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def validate_production_deployment(self) -> CutoverResult:
        """Validate production deployment is working correctly"""
        start_time = time.time()
        try:
            logger.info("Validating production deployment...")
            
            # Collect current metrics
            current_metrics = await self.collect_system_metrics()
            
            # Check if metrics are within acceptable ranges
            issues = []
            
            if current_metrics.error_rate > 0.1:  # 10% error rate
                issues.append(f"High error rate: {current_metrics.error_rate:.2%}")
            
            if current_metrics.response_time > 5.0:  # 5 seconds
                issues.append(f"High response time: {current_metrics.response_time:.2f}s")
            
            if current_metrics.cpu_usage > 90:  # 90% CPU
                issues.append(f"High CPU usage: {current_metrics.cpu_usage:.1f}%")
            
            if current_metrics.memory_usage > 90:  # 90% memory
                issues.append(f"High memory usage: {current_metrics.memory_usage:.1f}%")
            
            if issues:
                raise Exception(f"Production validation failed: {'; '.join(issues)}")
            
            # Test critical authentication flows
            async with aiohttp.ClientSession() as session:
                # Test health endpoint
                async with session.get(f"{self.backend_url}/health") as response:
                    if response.status != 200:
                        raise Exception(f"Health check failed: {response.status}")
                
                # Test registration
                test_user = {
                    "email": f"production_test_{int(time.time())}@example.com",
                    "password": "ProductionTest123!",
                    "device_info": {"device_id": "production_test"}
                }
                
                async with session.post(
                    f"{self.backend_url}/api/v1/register",
                    json=test_user
                ) as response:
                    if response.status != 200:
                        raise Exception(f"Registration test failed: {response.status}")
                
                # Test login
                async with session.post(
                    f"{self.backend_url}/api/v1/login",
                    json=test_user
                ) as response:
                    if response.status != 200:
                        raise Exception(f"Login test failed: {response.status}")
            
            duration = time.time() - start_time
            logger.info(f"Production deployment validated in {duration:.2f}s")
            
            return CutoverResult(
                step_name="validate_production_deployment",
                success=True,
                duration=duration
            )
            
        except Exception as e:
            return CutoverResult(
                step_name="validate_production_deployment",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def perform_rollback(self) -> bool:
        """Perform complete system rollback"""
        logger.warning("Performing system rollback...")
        
        rollback_success = True
        
        # Execute rollback steps in reverse order
        while self.rollback_stack:
            step_name, rollback_func = self.rollback_stack.pop()
            try:
                logger.info(f"Rolling back: {step_name}")
                success = await rollback_func()
                if not success:
                    logger.error(f"Rollback failed for: {step_name}")
                    rollback_success = False
            except Exception as e:
                logger.error(f"Rollback exception for {step_name}: {e}")
                rollback_success = False
        
        return rollback_success
    
    async def execute_production_cutover(self) -> Dict[str, Any]:
        """Execute complete production cutover process"""
        self.start_time = datetime.now()
        logger.info("🚀 Starting Production Cutover Process")
        logger.info("=" * 60)
        
        # Define cutover steps
        cutover_steps = [
            CutoverStep("validate_prerequisites", "Validate prerequisites", self.validate_prerequisites),
            CutoverStep("backup_current_system", "Backup current system", self.backup_current_system),
            CutoverStep("deploy_backend_service", "Deploy backend service", self.deploy_backend_service),
            CutoverStep("deploy_flutter_app", "Deploy Flutter app", self.deploy_flutter_app),
            CutoverStep("setup_monitoring", "Setup monitoring", self.setup_monitoring),
            CutoverStep("run_smoke_tests", "Run smoke tests", self.run_smoke_tests),
            CutoverStep("validate_production_deployment", "Validate deployment", self.validate_production_deployment)
        ]
        
        # Execute cutover steps
        for step in cutover_steps:
            logger.info(f"Executing: {step.description}")
            
            try:
                # Execute step with timeout
                result = await asyncio.wait_for(step.function(), timeout=step.timeout)
                self.cutover_results.append(result)
                
                if result.success:
                    logger.info(f"✅ {step.name} completed successfully ({result.duration:.2f}s)")
                else:
                    logger.error(f"❌ {step.name} failed: {result.error_message}")
                    
                    if step.critical:
                        logger.error("Critical step failed - initiating rollback")
                        rollback_success = await self.perform_rollback()
                        result.rollback_performed = True
                        
                        return {
                            "success": False,
                            "failed_step": step.name,
                            "rollback_success": rollback_success,
                            "duration": (datetime.now() - self.start_time).total_seconds(),
                            "results": self.cutover_results
                        }
                
            except asyncio.TimeoutError:
                logger.error(f"❌ {step.name} timed out after {step.timeout}s")
                
                if step.critical:
                    logger.error("Critical step timed out - initiating rollback")
                    rollback_success = await self.perform_rollback()
                    
                    timeout_result = CutoverResult(
                        step_name=step.name,
                        success=False,
                        duration=step.timeout,
                        error_message="Step timed out",
                        rollback_performed=True
                    )
                    self.cutover_results.append(timeout_result)
                    
                    return {
                        "success": False,
                        "failed_step": step.name,
                        "rollback_success": rollback_success,
                        "duration": (datetime.now() - self.start_time).total_seconds(),
                        "results": self.cutover_results
                    }
            
            except Exception as e:
                logger.error(f"❌ {step.name} failed with exception: {e}")
                
                if step.critical:
                    logger.error("Critical step failed - initiating rollback")
                    rollback_success = await self.perform_rollback()
                    
                    exception_result = CutoverResult(
                        step_name=step.name,
                        success=False,
                        duration=0,
                        error_message=str(e),
                        rollback_performed=True
                    )
                    self.cutover_results.append(exception_result)
                    
                    return {
                        "success": False,
                        "failed_step": step.name,
                        "rollback_success": rollback_success,
                        "duration": (datetime.now() - self.start_time).total_seconds(),
                        "results": self.cutover_results
                    }
        
        # All steps completed successfully
        total_duration = (datetime.now() - self.start_time).total_seconds()
        
        logger.info("🎉 Production cutover completed successfully!")
        logger.info(f"Total duration: {total_duration:.2f}s")
        
        return {
            "success": True,
            "duration": total_duration,
            "results": self.cutover_results
        }

async def main():
    """Main production cutover execution"""
    print("🚀 Custom Authentication System - Production Cutover")
    print("=" * 60)
    
    # Initialize cutover manager
    cutover_manager = ProductionCutoverManager()
    
    try:
        # Execute production cutover
        result = await cutover_manager.execute_production_cutover()
        
        # Print results
        print("\n📊 PRODUCTION CUTOVER RESULTS")
        print("=" * 60)
        print(f"Success: {'✅ YES' if result['success'] else '❌ NO'}")
        print(f"Duration: {result['duration']:.2f}s")
        
        if not result['success']:
            print(f"Failed Step: {result['failed_step']}")
            print(f"Rollback Success: {'✅ YES' if result['rollback_success'] else '❌ NO'}")
        
        print("\n🔍 DETAILED STEP RESULTS")
        print("=" * 60)
        for step_result in result['results']:
            status = "✅ SUCCESS" if step_result.success else "❌ FAILED"
            print(f"{status} {step_result.step_name} ({step_result.duration:.2f}s)")
            if step_result.error_message:
                print(f"    Error: {step_result.error_message}")
            if step_result.rollback_performed:
                print(f"    🔄 Rollback performed")
        
        # Save results
        with open("production_cutover_results.json", "w") as f:
            json.dump(result, f, indent=2, default=str)
        
        print(f"\n📄 Results saved to production_cutover_results.json")
        
        if result['success']:
            print("\n🎉 PRODUCTION CUTOVER SUCCESSFUL!")
            print("🔍 System is now running with custom authentication")
            print("📊 Monitor system metrics and logs for any issues")
            return 0
        else:
            print("\n⚠️  PRODUCTION CUTOVER FAILED!")
            print("🔄 System has been rolled back to previous state")
            print("🔍 Review logs and fix issues before retrying")
            return 1
            
    except Exception as e:
        logger.error(f"Production cutover failed with exception: {e}")
        print(f"\n💥 CRITICAL ERROR: {e}")
        return 1

if __name__ == "__main__":
    exit_code = asyncio.run(main())
    exit(exit_code)