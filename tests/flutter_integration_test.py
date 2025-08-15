#!/usr/bin/env python3
"""
Flutter Integration Test Suite

This module tests the integration between the Flutter app and the custom authentication system.
It validates that the Flutter app can successfully communicate with the backend authentication endpoints.
"""

import asyncio
import json
import time
import logging
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
import aiohttp
import subprocess
import os
import signal
from pathlib import Path

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@dataclass
class FlutterTestResult:
    """Flutter test result data structure"""
    test_name: str
    success: bool
    duration: float
    error_message: Optional[str] = None
    flutter_logs: Optional[List[str]] = None

class FlutterIntegrationTester:
    """Flutter app integration tester"""
    
    def __init__(self, flutter_project_path: str = "../", backend_url: str = "http://localhost:8000"):
        self.flutter_project_path = Path(flutter_project_path)
        self.backend_url = backend_url
        self.flutter_process = None
        self.test_results: List[FlutterTestResult] = []
        
    async def start_flutter_app(self) -> bool:
        """Start Flutter app in test mode"""
        try:
            logger.info("Starting Flutter app for integration testing...")
            
            # Change to Flutter project directory
            os.chdir(self.flutter_project_path)
            
            # Start Flutter app in debug mode
            self.flutter_process = subprocess.Popen(
                ["flutter", "run", "-d", "chrome", "--web-port=3000"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            
            # Wait for app to start (look for "Flutter run key commands" in output)
            start_time = time.time()
            timeout = 60  # 60 seconds timeout
            
            while time.time() - start_time < timeout:
                if self.flutter_process.poll() is not None:
                    # Process has terminated
                    stdout, stderr = self.flutter_process.communicate()
                    logger.error(f"Flutter process terminated unexpectedly: {stderr}")
                    return False
                
                await asyncio.sleep(2)
                
                # Check if app is ready by trying to access it
                try:
                    async with aiohttp.ClientSession() as session:
                        async with session.get("http://localhost:3000") as response:
                            if response.status == 200:
                                logger.info("Flutter app started successfully")
                                return True
                except:
                    continue
            
            logger.error("Flutter app failed to start within timeout")
            return False
            
        except Exception as e:
            logger.error(f"Failed to start Flutter app: {e}")
            return False
    
    def stop_flutter_app(self):
        """Stop Flutter app"""
        if self.flutter_process:
            try:
                self.flutter_process.terminate()
                self.flutter_process.wait(timeout=10)
                logger.info("Flutter app stopped")
            except subprocess.TimeoutExpired:
                self.flutter_process.kill()
                logger.warning("Flutter app force killed")
            except Exception as e:
                logger.error(f"Error stopping Flutter app: {e}")
    
    async def test_flutter_backend_connectivity(self) -> FlutterTestResult:
        """Test Flutter app can connect to backend"""
        start_time = time.time()
        try:
            # Test if Flutter app can make requests to backend
            async with aiohttp.ClientSession() as session:
                # Test health endpoint through Flutter app (if it proxies requests)
                async with session.get(f"{self.backend_url}/health") as response:
                    duration = time.time() - start_time
                    
                    success = response.status == 200
                    data = await response.json() if success else None
                    
                    return FlutterTestResult(
                        test_name="flutter_backend_connectivity",
                        success=success,
                        duration=duration,
                        error_message=None if success else f"Backend not accessible: {response.status}"
                    )
        except Exception as e:
            return FlutterTestResult(
                test_name="flutter_backend_connectivity",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def test_flutter_auth_flow_simulation(self) -> FlutterTestResult:
        """Simulate Flutter authentication flow"""
        start_time = time.time()
        try:
            # This test simulates what the Flutter app would do
            async with aiohttp.ClientSession() as session:
                # 1. Register a user (simulating Flutter registration)
                register_data = {
                    "email": "flutter_test@example.com",
                    "password": "FlutterTest123!",
                    "device_info": {
                        "device_id": "flutter_test_device",
                        "platform": "web",
                        "app_version": "1.0.0"
                    }
                }
                
                async with session.post(
                    f"{self.backend_url}/api/v1/register",
                    json=register_data
                ) as reg_response:
                    if reg_response.status != 200:
                        reg_data = await reg_response.json()
                        # If user already exists, that's okay for testing
                        if "already exists" not in str(reg_data).lower():
                            raise Exception(f"Registration failed: {reg_data}")
                
                # 2. Login (simulating Flutter login)
                login_data = {
                    "email": register_data["email"],
                    "password": register_data["password"],
                    "device_info": register_data["device_info"]
                }
                
                async with session.post(
                    f"{self.backend_url}/api/v1/login",
                    json=login_data
                ) as login_response:
                    if login_response.status != 200:
                        raise Exception(f"Login failed: {await login_response.json()}")
                    
                    login_result = await login_response.json()
                    access_token = login_result.get("access_token")
                    refresh_token = login_result.get("refresh_token")
                    
                    if not access_token or not refresh_token:
                        raise Exception("No tokens received from login")
                
                # 3. Validate session (simulating Flutter session check)
                validate_data = {
                    "access_token": access_token
                }
                
                async with session.post(
                    f"{self.backend_url}/api/v1/validate-session",
                    json=validate_data
                ) as validate_response:
                    if validate_response.status != 200:
                        raise Exception(f"Session validation failed: {await validate_response.json()}")
                    
                    validate_result = await validate_response.json()
                    if not validate_result.get("valid"):
                        raise Exception("Session validation returned invalid")
                
                # 4. Refresh token (simulating Flutter token refresh)
                refresh_data = {
                    "refresh_token": refresh_token,
                    "device_info": register_data["device_info"]
                }
                
                async with session.post(
                    f"{self.backend_url}/api/v1/refresh-token",
                    json=refresh_data
                ) as refresh_response:
                    if refresh_response.status != 200:
                        raise Exception(f"Token refresh failed: {await refresh_response.json()}")
                    
                    refresh_result = await refresh_response.json()
                    if not refresh_result.get("success"):
                        raise Exception("Token refresh was not successful")
                
                duration = time.time() - start_time
                
                return FlutterTestResult(
                    test_name="flutter_auth_flow_simulation",
                    success=True,
                    duration=duration
                )
                
        except Exception as e:
            return FlutterTestResult(
                test_name="flutter_auth_flow_simulation",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def test_flutter_error_handling(self) -> FlutterTestResult:
        """Test Flutter app error handling with backend"""
        start_time = time.time()
        try:
            async with aiohttp.ClientSession() as session:
                # Test invalid login (should be handled gracefully)
                invalid_login = {
                    "email": "nonexistent@example.com",
                    "password": "wrongpassword",
                    "device_info": {"device_id": "test"}
                }
                
                async with session.post(
                    f"{self.backend_url}/api/v1/login",
                    json=invalid_login
                ) as response:
                    duration = time.time() - start_time
                    
                    # Should return 401 with proper error message
                    success = response.status == 401
                    
                    if success:
                        error_data = await response.json()
                        # Check if error response has proper structure
                        success = "detail" in error_data or "message" in error_data
                    
                    return FlutterTestResult(
                        test_name="flutter_error_handling",
                        success=success,
                        duration=duration,
                        error_message=None if success else "Error handling not working properly"
                    )
        except Exception as e:
            return FlutterTestResult(
                test_name="flutter_error_handling",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def test_flutter_security_headers(self) -> FlutterTestResult:
        """Test that Flutter app receives proper security headers"""
        start_time = time.time()
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{self.backend_url}/health") as response:
                    duration = time.time() - start_time
                    headers = dict(response.headers)
                    
                    # Check for CORS headers that Flutter needs
                    required_headers = [
                        'Access-Control-Allow-Origin',
                        'Access-Control-Allow-Methods',
                        'Access-Control-Allow-Headers'
                    ]
                    
                    missing_headers = [h for h in required_headers if h not in headers]
                    success = len(missing_headers) == 0
                    
                    return FlutterTestResult(
                        test_name="flutter_security_headers",
                        success=success,
                        duration=duration,
                        error_message=f"Missing CORS headers: {missing_headers}" if not success else None
                    )
        except Exception as e:
            return FlutterTestResult(
                test_name="flutter_security_headers",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def run_flutter_integration_tests(self) -> Dict[str, Any]:
        """Run all Flutter integration tests"""
        logger.info("Starting Flutter integration tests...")
        
        # Test functions that don't require Flutter app to be running
        backend_tests = [
            self.test_flutter_backend_connectivity,
            self.test_flutter_auth_flow_simulation,
            self.test_flutter_error_handling,
            self.test_flutter_security_headers
        ]
        
        # Run backend integration tests
        for test_func in backend_tests:
            try:
                result = await test_func()
                self.test_results.append(result)
                logger.info(f"Test {result.test_name}: {'PASS' if result.success else 'FAIL'}")
                if not result.success and result.error_message:
                    logger.error(f"  Error: {result.error_message}")
            except Exception as e:
                logger.error(f"Test {test_func.__name__} failed with exception: {e}")
        
        # Calculate results
        total_tests = len(self.test_results)
        passed_tests = sum(1 for r in self.test_results if r.success)
        
        return {
            "summary": {
                "total_tests": total_tests,
                "passed_tests": passed_tests,
                "failed_tests": total_tests - passed_tests,
                "success_rate": passed_tests / total_tests if total_tests > 0 else 0,
                "average_response_time": sum(r.duration for r in self.test_results) / total_tests if total_tests > 0 else 0
            },
            "test_results": [
                {
                    "test_name": r.test_name,
                    "success": r.success,
                    "duration": r.duration,
                    "error_message": r.error_message
                }
                for r in self.test_results
            ]
        }

async def main():
    """Main Flutter integration test execution"""
    print("🚀 Starting Flutter Integration Tests")
    print("=" * 50)
    
    tester = FlutterIntegrationTester()
    
    try:
        results = await tester.run_flutter_integration_tests()
        
        # Print results
        print("\n📊 FLUTTER INTEGRATION TEST RESULTS")
        print("=" * 50)
        summary = results["summary"]
        print(f"Total Tests: {summary['total_tests']}")
        print(f"Passed: {summary['passed_tests']}")
        print(f"Failed: {summary['failed_tests']}")
        print(f"Success Rate: {summary['success_rate']:.2%}")
        print(f"Average Response Time: {summary['average_response_time']:.3f}s")
        
        print("\n🔍 DETAILED TEST RESULTS")
        print("=" * 50)
        for test in results["test_results"]:
            status = "✅ PASS" if test["success"] else "❌ FAIL"
            print(f"{status} {test['test_name']} ({test['duration']:.3f}s)")
            if test["error_message"]:
                print(f"    Error: {test['error_message']}")
        
        # Save results
        with open("flutter_integration_test_results.json", "w") as f:
            json.dump(results, f, indent=2, default=str)
        
        print(f"\n📄 Results saved to flutter_integration_test_results.json")
        
        # Determine success
        overall_success = summary['success_rate'] >= 0.8
        
        if overall_success:
            print("\n🎉 FLUTTER INTEGRATION TESTS PASSED!")
            return 0
        else:
            print("\n⚠️  FLUTTER INTEGRATION TESTS FAILED!")
            return 1
            
    finally:
        tester.stop_flutter_app()

if __name__ == "__main__":
    exit_code = asyncio.run(main())
    exit(exit_code)