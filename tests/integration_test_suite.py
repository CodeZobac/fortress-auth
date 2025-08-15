#!/usr/bin/env python3
"""
Comprehensive Integration Test Suite for Custom Authentication System

This test suite performs end-to-end integration testing of the authentication system
including Flutter app integration, load testing, security validation, and production readiness.
"""

import asyncio
import json
import time
import random
import string
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor
import aiohttp
import requests
from urllib.parse import urljoin

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@dataclass
class TestResult:
    """Test result data structure"""
    test_name: str
    success: bool
    duration: float
    error_message: Optional[str] = None
    response_data: Optional[Dict] = None
    security_score: Optional[int] = None

@dataclass
class LoadTestMetrics:
    """Load test metrics"""
    total_requests: int
    successful_requests: int
    failed_requests: int
    average_response_time: float
    max_response_time: float
    min_response_time: float
    requests_per_second: float
    error_rate: float

class AuthenticationIntegrationTester:
    """Comprehensive authentication system integration tester"""
    
    def __init__(self, base_url: str = "http://localhost:8000"):
        self.base_url = base_url
        self.session = aiohttp.ClientSession()
        self.test_results: List[TestResult] = []
        self.test_users: List[Dict] = []
        
    async def __aenter__(self):
        return self
        
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.session.close()
    
    def generate_test_user(self) -> Dict[str, str]:
        """Generate a random test user"""
        random_suffix = ''.join(random.choices(string.ascii_lowercase + string.digits, k=8))
        return {
            "email": f"test_{random_suffix}@example.com",
            "password": f"TestPass123!{random_suffix}",
            "device_info": {
                "device_id": f"test_device_{random_suffix}",
                "platform": "test",
                "app_version": "1.0.0"
            }
        }
    
    async def test_health_check(self) -> TestResult:
        """Test system health and availability"""
        start_time = time.time()
        try:
            async with self.session.get(f"{self.base_url}/health") as response:
                duration = time.time() - start_time
                data = await response.json()
                
                success = response.status == 200 and data.get("status") == "healthy"
                
                return TestResult(
                    test_name="health_check",
                    success=success,
                    duration=duration,
                    response_data=data
                )
        except Exception as e:
            return TestResult(
                test_name="health_check",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def test_user_registration_flow(self) -> TestResult:
        """Test complete user registration flow"""
        start_time = time.time()
        try:
            user = self.generate_test_user()
            
            # Register user
            async with self.session.post(
                f"{self.base_url}/api/v1/register",
                json=user
            ) as response:
                duration = time.time() - start_time
                data = await response.json()
                
                success = response.status == 200 and data.get("success", False)
                
                if success:
                    self.test_users.append({**user, "user_id": data.get("user_id")})
                
                return TestResult(
                    test_name="user_registration",
                    success=success,
                    duration=duration,
                    response_data=data
                )
        except Exception as e:
            return TestResult(
                test_name="user_registration",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def test_user_login_flow(self) -> TestResult:
        """Test complete user login flow"""
        start_time = time.time()
        try:
            # First register a user
            user = self.generate_test_user()
            
            # Register
            async with self.session.post(
                f"{self.base_url}/api/v1/register",
                json=user
            ) as reg_response:
                if reg_response.status != 200:
                    raise Exception("Failed to register test user")
            
            # Login
            login_data = {
                "email": user["email"],
                "password": user["password"],
                "device_info": user["device_info"]
            }
            
            async with self.session.post(
                f"{self.base_url}/api/v1/login",
                json=login_data
            ) as response:
                duration = time.time() - start_time
                data = await response.json()
                
                success = (response.status == 200 and 
                          data.get("success", False) and
                          data.get("access_token") is not None)
                
                return TestResult(
                    test_name="user_login",
                    success=success,
                    duration=duration,
                    response_data=data,
                    security_score=data.get("security_score")
                )
        except Exception as e:
            return TestResult(
                test_name="user_login",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def test_token_refresh_flow(self) -> TestResult:
        """Test token refresh functionality"""
        start_time = time.time()
        try:
            # Register and login first
            user = self.generate_test_user()
            
            # Register
            async with self.session.post(
                f"{self.base_url}/api/v1/register",
                json=user
            ) as reg_response:
                if reg_response.status != 200:
                    raise Exception("Failed to register test user")
            
            # Login to get tokens
            login_data = {
                "email": user["email"],
                "password": user["password"],
                "device_info": user["device_info"]
            }
            
            async with self.session.post(
                f"{self.base_url}/api/v1/login",
                json=login_data
            ) as login_response:
                if login_response.status != 200:
                    raise Exception("Failed to login test user")
                
                login_data = await login_response.json()
                refresh_token = login_data.get("refresh_token")
                
                if not refresh_token:
                    raise Exception("No refresh token received")
            
            # Refresh tokens
            refresh_data = {
                "refresh_token": refresh_token,
                "device_info": user["device_info"]
            }
            
            async with self.session.post(
                f"{self.base_url}/api/v1/refresh-token",
                json=refresh_data
            ) as response:
                duration = time.time() - start_time
                data = await response.json()
                
                success = (response.status == 200 and 
                          data.get("success", False) and
                          data.get("access_token") is not None)
                
                return TestResult(
                    test_name="token_refresh",
                    success=success,
                    duration=duration,
                    response_data=data
                )
        except Exception as e:
            return TestResult(
                test_name="token_refresh",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def test_session_validation_flow(self) -> TestResult:
        """Test session validation functionality"""
        start_time = time.time()
        try:
            # Register and login first
            user = self.generate_test_user()
            
            # Register
            async with self.session.post(
                f"{self.base_url}/api/v1/register",
                json=user
            ) as reg_response:
                if reg_response.status != 200:
                    raise Exception("Failed to register test user")
            
            # Login to get access token
            login_data = {
                "email": user["email"],
                "password": user["password"],
                "device_info": user["device_info"]
            }
            
            async with self.session.post(
                f"{self.base_url}/api/v1/login",
                json=login_data
            ) as login_response:
                if login_response.status != 200:
                    raise Exception("Failed to login test user")
                
                login_data = await login_response.json()
                access_token = login_data.get("access_token")
                
                if not access_token:
                    raise Exception("No access token received")
            
            # Validate session
            validation_data = {
                "access_token": access_token
            }
            
            async with self.session.post(
                f"{self.base_url}/api/v1/validate-session",
                json=validation_data
            ) as response:
                duration = time.time() - start_time
                data = await response.json()
                
                success = (response.status == 200 and 
                          data.get("valid", False))
                
                return TestResult(
                    test_name="session_validation",
                    success=success,
                    duration=duration,
                    response_data=data
                )
        except Exception as e:
            return TestResult(
                test_name="session_validation",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def test_password_reset_flow(self) -> TestResult:
        """Test complete password reset flow"""
        start_time = time.time()
        try:
            # Register a user first
            user = self.generate_test_user()
            
            async with self.session.post(
                f"{self.base_url}/api/v1/register",
                json=user
            ) as reg_response:
                if reg_response.status != 200:
                    raise Exception("Failed to register test user")
            
            # Request password reset
            reset_request = {
                "email": user["email"]
            }
            
            async with self.session.post(
                f"{self.base_url}/api/v1/send-password-reset",
                json=reset_request
            ) as response:
                duration = time.time() - start_time
                data = await response.json()
                
                success = response.status == 200 and data.get("success", False)
                
                return TestResult(
                    test_name="password_reset_request",
                    success=success,
                    duration=duration,
                    response_data=data
                )
        except Exception as e:
            return TestResult(
                test_name="password_reset_request",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def test_logout_flow(self) -> TestResult:
        """Test user logout functionality"""
        start_time = time.time()
        try:
            # Register and login first
            user = self.generate_test_user()
            
            # Register
            async with self.session.post(
                f"{self.base_url}/api/v1/register",
                json=user
            ) as reg_response:
                if reg_response.status != 200:
                    raise Exception("Failed to register test user")
            
            # Login to get session
            login_data = {
                "email": user["email"],
                "password": user["password"],
                "device_info": user["device_info"]
            }
            
            async with self.session.post(
                f"{self.base_url}/api/v1/login",
                json=login_data
            ) as login_response:
                if login_response.status != 200:
                    raise Exception("Failed to login test user")
                
                login_data = await login_response.json()
                session_id = login_data.get("session_id")
                
                if not session_id:
                    raise Exception("No session ID received")
            
            # Logout
            logout_data = {
                "session_id": session_id,
                "all_devices": False
            }
            
            async with self.session.post(
                f"{self.base_url}/api/v1/logout",
                json=logout_data
            ) as response:
                duration = time.time() - start_time
                data = await response.json()
                
                success = response.status == 200 and data.get("success", False)
                
                return TestResult(
                    test_name="user_logout",
                    success=success,
                    duration=duration,
                    response_data=data
                )
        except Exception as e:
            return TestResult(
                test_name="user_logout",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def test_security_headers(self) -> TestResult:
        """Test security headers implementation"""
        start_time = time.time()
        try:
            async with self.session.get(f"{self.base_url}/health") as response:
                duration = time.time() - start_time
                headers = dict(response.headers)
                
                # Check for required security headers
                required_headers = [
                    'X-Content-Type-Options',
                    'X-Frame-Options',
                    'X-XSS-Protection',
                    'Strict-Transport-Security',
                    'Content-Security-Policy'
                ]
                
                missing_headers = [h for h in required_headers if h not in headers]
                success = len(missing_headers) == 0
                
                return TestResult(
                    test_name="security_headers",
                    success=success,
                    duration=duration,
                    response_data={
                        "headers": headers,
                        "missing_headers": missing_headers
                    }
                )
        except Exception as e:
            return TestResult(
                test_name="security_headers",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def test_rate_limiting(self) -> TestResult:
        """Test rate limiting functionality"""
        start_time = time.time()
        try:
            # Make multiple rapid requests to trigger rate limiting
            tasks = []
            for _ in range(10):
                task = self.session.post(
                    f"{self.base_url}/api/v1/login",
                    json={
                        "email": "nonexistent@example.com",
                        "password": "wrongpassword",
                        "device_info": {"device_id": "test"}
                    }
                )
                tasks.append(task)
            
            responses = await asyncio.gather(*tasks, return_exceptions=True)
            duration = time.time() - start_time
            
            # Check if any requests were rate limited (429 status)
            rate_limited = any(
                hasattr(r, 'status') and r.status == 429 
                for r in responses if not isinstance(r, Exception)
            )
            
            return TestResult(
                test_name="rate_limiting",
                success=rate_limited,
                duration=duration,
                response_data={"rate_limited": rate_limited}
            )
        except Exception as e:
            return TestResult(
                test_name="rate_limiting",
                success=False,
                duration=time.time() - start_time,
                error_message=str(e)
            )
    
    async def perform_load_test(self, 
                              endpoint: str, 
                              payload: Dict, 
                              concurrent_users: int = 10, 
                              duration_seconds: int = 30) -> LoadTestMetrics:
        """Perform load testing on an endpoint"""
        
        async def make_request():
            start = time.time()
            try:
                async with self.session.post(f"{self.base_url}{endpoint}", json=payload) as response:
                    await response.json()
                    return time.time() - start, response.status == 200
            except Exception:
                return time.time() - start, False
        
        # Run load test
        start_time = time.time()
        end_time = start_time + duration_seconds
        
        response_times = []
        success_count = 0
        total_count = 0
        
        while time.time() < end_time:
            # Create batch of concurrent requests
            tasks = [make_request() for _ in range(concurrent_users)]
            results = await asyncio.gather(*tasks)
            
            for response_time, success in results:
                response_times.append(response_time)
                total_count += 1
                if success:
                    success_count += 1
        
        # Calculate metrics
        actual_duration = time.time() - start_time
        
        return LoadTestMetrics(
            total_requests=total_count,
            successful_requests=success_count,
            failed_requests=total_count - success_count,
            average_response_time=sum(response_times) / len(response_times) if response_times else 0,
            max_response_time=max(response_times) if response_times else 0,
            min_response_time=min(response_times) if response_times else 0,
            requests_per_second=total_count / actual_duration,
            error_rate=(total_count - success_count) / total_count if total_count > 0 else 0
        )
    
    async def run_comprehensive_tests(self) -> Dict[str, Any]:
        """Run all integration tests"""
        logger.info("Starting comprehensive integration tests...")
        
        # Basic functionality tests
        test_functions = [
            self.test_health_check,
            self.test_user_registration_flow,
            self.test_user_login_flow,
            self.test_token_refresh_flow,
            self.test_session_validation_flow,
            self.test_password_reset_flow,
            self.test_logout_flow,
            self.test_security_headers,
            self.test_rate_limiting
        ]
        
        # Run basic tests
        for test_func in test_functions:
            try:
                result = await test_func()
                self.test_results.append(result)
                logger.info(f"Test {result.test_name}: {'PASS' if result.success else 'FAIL'}")
                if not result.success and result.error_message:
                    logger.error(f"  Error: {result.error_message}")
            except Exception as e:
                logger.error(f"Test {test_func.__name__} failed with exception: {e}")
        
        # Load testing
        logger.info("Starting load tests...")
        
        # Test login endpoint under load
        login_payload = {
            "email": "loadtest@example.com",
            "password": "LoadTest123!",
            "device_info": {"device_id": "load_test"}
        }
        
        # Register load test user first
        try:
            async with self.session.post(
                f"{self.base_url}/api/v1/register",
                json=login_payload
            ) as response:
                pass  # Ignore if user already exists
        except:
            pass
        
        load_metrics = await self.perform_load_test(
            "/api/v1/login",
            login_payload,
            concurrent_users=5,
            duration_seconds=10
        )
        
        # Calculate overall results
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
                    "error_message": r.error_message,
                    "security_score": r.security_score
                }
                for r in self.test_results
            ],
            "load_test_metrics": {
                "total_requests": load_metrics.total_requests,
                "successful_requests": load_metrics.successful_requests,
                "failed_requests": load_metrics.failed_requests,
                "average_response_time": load_metrics.average_response_time,
                "max_response_time": load_metrics.max_response_time,
                "min_response_time": load_metrics.min_response_time,
                "requests_per_second": load_metrics.requests_per_second,
                "error_rate": load_metrics.error_rate
            }
        }

async def main():
    """Main test execution function"""
    print("🚀 Starting Custom Authentication System Integration Tests")
    print("=" * 60)
    
    async with AuthenticationIntegrationTester() as tester:
        results = await tester.run_comprehensive_tests()
        
        # Print results
        print("\n📊 TEST RESULTS SUMMARY")
        print("=" * 60)
        summary = results["summary"]
        print(f"Total Tests: {summary['total_tests']}")
        print(f"Passed: {summary['passed_tests']}")
        print(f"Failed: {summary['failed_tests']}")
        print(f"Success Rate: {summary['success_rate']:.2%}")
        print(f"Average Response Time: {summary['average_response_time']:.3f}s")
        
        print("\n🔍 DETAILED TEST RESULTS")
        print("=" * 60)
        for test in results["test_results"]:
            status = "✅ PASS" if test["success"] else "❌ FAIL"
            print(f"{status} {test['test_name']} ({test['duration']:.3f}s)")
            if test["error_message"]:
                print(f"    Error: {test['error_message']}")
            if test["security_score"]:
                print(f"    Security Score: {test['security_score']}")
        
        print("\n⚡ LOAD TEST RESULTS")
        print("=" * 60)
        load = results["load_test_metrics"]
        print(f"Total Requests: {load['total_requests']}")
        print(f"Successful: {load['successful_requests']}")
        print(f"Failed: {load['failed_requests']}")
        print(f"Requests/Second: {load['requests_per_second']:.2f}")
        print(f"Average Response Time: {load['average_response_time']:.3f}s")
        print(f"Max Response Time: {load['max_response_time']:.3f}s")
        print(f"Error Rate: {load['error_rate']:.2%}")
        
        # Save results to file
        with open("integration_test_results.json", "w") as f:
            json.dump(results, f, indent=2, default=str)
        
        print(f"\n📄 Results saved to integration_test_results.json")
        
        # Determine overall success
        overall_success = (
            summary['success_rate'] >= 0.8 and  # 80% test pass rate
            load['error_rate'] <= 0.1 and       # 10% max error rate
            load['average_response_time'] <= 1.0 # 1 second max avg response time
        )
        
        if overall_success:
            print("\n🎉 INTEGRATION TESTS PASSED - System ready for production!")
            return 0
        else:
            print("\n⚠️  INTEGRATION TESTS FAILED - System needs attention before production")
            return 1

if __name__ == "__main__":
    exit_code = asyncio.run(main())
    exit(exit_code)