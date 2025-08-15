#!/usr/bin/env python3
"""
Rate Limiting and DDoS Protection Test Suite

This script tests the rate limiting and DDoS protection mechanisms
of the authentication system.
"""

import asyncio
import time
import json
import sys
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor
import httpx
from pathlib import Path


class RateLimitTestResult:
    """Container for rate limiting test results."""
    
    def __init__(self, test_name: str):
        self.test_name = test_name
        self.start_time = datetime.utcnow()
        self.end_time: Optional[datetime] = None
        self.total_requests = 0
        self.successful_requests = 0
        self.rate_limited_requests = 0
        self.error_requests = 0
        self.response_times: List[float] = []
        self.rate_limit_triggered = False
        self.rate_limit_threshold: Optional[int] = None
        self.progressive_delays_detected = False
        self.findings: List[str] = []
        self.recommendations: List[str] = []
    
    def add_finding(self, finding: str):
        """Add a test finding."""
        self.findings.append(finding)
    
    def add_recommendation(self, recommendation: str):
        """Add a recommendation."""
        self.recommendations.append(recommendation)
    
    def finalize(self):
        """Finalize the test result."""
        self.end_time = datetime.utcnow()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for reporting."""
        return {
            "test_name": self.test_name,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "duration_seconds": (self.end_time - self.start_time).total_seconds() if self.end_time else None,
            "total_requests": self.total_requests,
            "successful_requests": self.successful_requests,
            "rate_limited_requests": self.rate_limited_requests,
            "error_requests": self.error_requests,
            "rate_limit_triggered": self.rate_limit_triggered,
            "rate_limit_threshold": self.rate_limit_threshold,
            "progressive_delays_detected": self.progressive_delays_detected,
            "avg_response_time": sum(self.response_times) / len(self.response_times) if self.response_times else 0,
            "max_response_time": max(self.response_times) if self.response_times else 0,
            "min_response_time": min(self.response_times) if self.response_times else 0,
            "findings": self.findings,
            "recommendations": self.recommendations
        }


class RateLimitTester:
    """Rate limiting and DDoS protection tester."""
    
    def __init__(self, base_url: str = "http://localhost:8000"):
        self.base_url = base_url
        self.results: List[RateLimitTestResult] = []
    
    async def run_all_tests(self) -> Dict[str, Any]:
        """Run all rate limiting tests."""
        print("🚦 Starting Rate Limiting and DDoS Protection Tests")
        print("=" * 60)
        
        test_methods = [
            ("Login Rate Limiting", self.test_login_rate_limiting),
            ("Registration Rate Limiting", self.test_registration_rate_limiting),
            ("Password Reset Rate Limiting", self.test_password_reset_rate_limiting),
            ("Concurrent Connection Limits", self.test_concurrent_connections),
            ("Burst Request Handling", self.test_burst_requests),
            ("IP-based Rate Limiting", self.test_ip_rate_limiting),
            ("Progressive Delay Testing", self.test_progressive_delays),
            ("Rate Limit Recovery", self.test_rate_limit_recovery)
        ]
        
        for test_name, test_method in test_methods:
            print(f"\n🧪 Running {test_name}...")
            try:
                await test_method()
            except Exception as e:
                result = RateLimitTestResult(f"{test_name} - Error")
                result.add_finding(f"Test failed with error: {str(e)}")
                result.finalize()
                self.results.append(result)
        
        return self.generate_report()
    
    async def test_login_rate_limiting(self):
        """Test rate limiting on login endpoint."""
        result = RateLimitTestResult("Login Rate Limiting")
        
        login_data = {
            "email": "test@example.com",
            "password": "wrongpassword",
            "device_info": {"userAgent": "RateLimitTest"}
        }
        
        async with httpx.AsyncClient(timeout=30.0) as client:
            for i in range(50):  # Try 50 requests
                start_time = time.time()
                result.total_requests += 1
                
                try:
                    response = await client.post(
                        f"{self.base_url}/api/v1/login",
                        json=login_data
                    )
                    
                    response_time = time.time() - start_time
                    result.response_times.append(response_time)
                    
                    if response.status_code == 429:  # Too Many Requests
                        result.rate_limited_requests += 1
                        if not result.rate_limit_triggered:
                            result.rate_limit_triggered = True
                            result.rate_limit_threshold = i + 1
                            result.add_finding(f"Rate limiting triggered after {i + 1} requests")
                    elif response.status_code == 200:
                        result.successful_requests += 1
                    else:
                        result.error_requests += 1
                    
                    # Check for progressive delays
                    if i > 5 and response_time > 2.0:
                        result.progressive_delays_detected = True
                        result.add_finding(f"Progressive delay detected: {response_time:.2f}s at request {i + 1}")
                    
                    # If rate limited, test a few more to confirm consistency
                    if result.rate_limit_triggered and i > result.rate_limit_threshold + 5:
                        break
                        
                except httpx.TimeoutException:
                    result.error_requests += 1
                    result.add_finding(f"Request timeout at attempt {i + 1}")
                except Exception as e:
                    result.error_requests += 1
                    result.add_finding(f"Request error at attempt {i + 1}: {str(e)}")
                
                # Small delay between requests
                await asyncio.sleep(0.1)
        
        # Analyze results
        if result.rate_limit_triggered:
            result.add_finding("✅ Rate limiting is functioning properly")
            result.add_recommendation("Rate limiting threshold appears appropriate")
        else:
            result.add_finding("❌ No rate limiting detected - potential DoS vulnerability")
            result.add_recommendation("Implement rate limiting on login endpoint")
        
        if result.progressive_delays_detected:
            result.add_finding("✅ Progressive delay mechanism detected")
        else:
            result.add_recommendation("Consider implementing progressive delays")
        
        result.finalize()
        self.results.append(result)
    
    async def test_registration_rate_limiting(self):
        """Test rate limiting on registration endpoint."""
        result = RateLimitTestResult("Registration Rate Limiting")
        
        async with httpx.AsyncClient(timeout=30.0) as client:
            for i in range(30):  # Try 30 registration requests
                start_time = time.time()
                result.total_requests += 1
                
                registration_data = {
                    "email": f"test{i}@example.com",
                    "password": "TestPassword123!",
                    "device_info": {"userAgent": "RateLimitTest"}
                }
                
                try:
                    response = await client.post(
                        f"{self.base_url}/api/v1/register",
                        json=registration_data
                    )
                    
                    response_time = time.time() - start_time
                    result.response_times.append(response_time)
                    
                    if response.status_code == 429:
                        result.rate_limited_requests += 1
                        if not result.rate_limit_triggered:
                            result.rate_limit_triggered = True
                            result.rate_limit_threshold = i + 1
                            result.add_finding(f"Registration rate limiting triggered after {i + 1} requests")
                    elif response.status_code in [200, 201]:
                        result.successful_requests += 1
                    else:
                        result.error_requests += 1
                    
                    if result.rate_limit_triggered and i > result.rate_limit_threshold + 3:
                        break
                        
                except Exception as e:
                    result.error_requests += 1
                    result.add_finding(f"Registration request error: {str(e)}")
                
                await asyncio.sleep(0.2)  # Slightly longer delay for registration
        
        if result.rate_limit_triggered:
            result.add_finding("✅ Registration rate limiting is functioning")
        else:
            result.add_finding("⚠️ No registration rate limiting detected")
            result.add_recommendation("Implement rate limiting on registration endpoint")
        
        result.finalize()
        self.results.append(result)
    
    async def test_password_reset_rate_limiting(self):
        """Test rate limiting on password reset endpoint."""
        result = RateLimitTestResult("Password Reset Rate Limiting")
        
        reset_data = {
            "email": "test@example.com"
        }
        
        async with httpx.AsyncClient(timeout=30.0) as client:
            for i in range(20):  # Try 20 password reset requests
                start_time = time.time()
                result.total_requests += 1
                
                try:
                    response = await client.post(
                        f"{self.base_url}/api/v1/send-password-reset",
                        json=reset_data
                    )
                    
                    response_time = time.time() - start_time
                    result.response_times.append(response_time)
                    
                    if response.status_code == 429:
                        result.rate_limited_requests += 1
                        if not result.rate_limit_triggered:
                            result.rate_limit_triggered = True
                            result.rate_limit_threshold = i + 1
                            result.add_finding(f"Password reset rate limiting triggered after {i + 1} requests")
                    elif response.status_code == 200:
                        result.successful_requests += 1
                    else:
                        result.error_requests += 1
                    
                    if result.rate_limit_triggered and i > result.rate_limit_threshold + 2:
                        break
                        
                except Exception as e:
                    result.error_requests += 1
                    result.add_finding(f"Password reset request error: {str(e)}")
                
                await asyncio.sleep(0.5)  # Longer delay for password reset
        
        if result.rate_limit_triggered:
            result.add_finding("✅ Password reset rate limiting is functioning")
        else:
            result.add_finding("⚠️ No password reset rate limiting detected")
            result.add_recommendation("Implement strict rate limiting on password reset")
        
        result.finalize()
        self.results.append(result)
    
    async def test_concurrent_connections(self):
        """Test concurrent connection limits."""
        result = RateLimitTestResult("Concurrent Connection Limits")
        
        async def make_request(client, request_id):
            try:
                start_time = time.time()
                response = await client.get(f"{self.base_url}/health")
                response_time = time.time() - start_time
                return {
                    "id": request_id,
                    "status_code": response.status_code,
                    "response_time": response_time,
                    "success": True
                }
            except Exception as e:
                return {
                    "id": request_id,
                    "error": str(e),
                    "success": False
                }
        
        # Test with 100 concurrent requests
        async with httpx.AsyncClient(timeout=30.0) as client:
            tasks = [make_request(client, i) for i in range(100)]
            responses = await asyncio.gather(*tasks, return_exceptions=True)
            
            successful = 0
            failed = 0
            total_response_time = 0
            
            for response in responses:
                result.total_requests += 1
                if isinstance(response, dict) and response.get("success"):
                    successful += 1
                    result.successful_requests += 1
                    total_response_time += response["response_time"]
                    result.response_times.append(response["response_time"])
                else:
                    failed += 1
                    result.error_requests += 1
            
            failure_rate = (failed / len(responses)) * 100
            
            if failure_rate > 20:  # More than 20% failed
                result.add_finding(f"✅ Connection limiting detected: {failure_rate:.1f}% requests failed")
                result.rate_limit_triggered = True
            else:
                result.add_finding(f"⚠️ No connection limiting: {failure_rate:.1f}% failure rate")
                result.add_recommendation("Implement connection limits to prevent resource exhaustion")
        
        result.finalize()
        self.results.append(result)
    
    async def test_burst_requests(self):
        """Test handling of burst requests."""
        result = RateLimitTestResult("Burst Request Handling")
        
        login_data = {
            "email": "burst@example.com",
            "password": "wrongpassword",
            "device_info": {"userAgent": "BurstTest"}
        }
        
        # Send 20 requests as fast as possible
        async with httpx.AsyncClient(timeout=30.0) as client:
            tasks = []
            for i in range(20):
                task = client.post(f"{self.base_url}/api/v1/login", json=login_data)
                tasks.append(task)
            
            start_time = time.time()
            responses = await asyncio.gather(*tasks, return_exceptions=True)
            total_time = time.time() - start_time
            
            rate_limited_count = 0
            successful_count = 0
            error_count = 0
            
            for response in responses:
                result.total_requests += 1
                if isinstance(response, httpx.Response):
                    if response.status_code == 429:
                        rate_limited_count += 1
                        result.rate_limited_requests += 1
                    elif response.status_code == 200:
                        successful_count += 1
                        result.successful_requests += 1
                    else:
                        error_count += 1
                        result.error_requests += 1
                else:
                    error_count += 1
                    result.error_requests += 1
            
            if rate_limited_count > 0:
                result.rate_limit_triggered = True
                result.add_finding(f"✅ Burst protection active: {rate_limited_count}/20 requests rate limited")
            else:
                result.add_finding("⚠️ No burst protection detected")
                result.add_recommendation("Implement burst request protection")
            
            result.add_finding(f"Burst test completed in {total_time:.2f} seconds")
        
        result.finalize()
        self.results.append(result)
    
    async def test_ip_rate_limiting(self):
        """Test IP-based rate limiting (simulated)."""
        result = RateLimitTestResult("IP-based Rate Limiting")
        
        # This test is limited since we can't easily change IP addresses
        # We'll test the same IP with different user agents
        
        user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
        ]
        
        async with httpx.AsyncClient(timeout=30.0) as client:
            for user_agent in user_agents:
                for i in range(15):  # 15 requests per user agent
                    result.total_requests += 1
                    
                    login_data = {
                        "email": f"ip_test_{i}@example.com",
                        "password": "wrongpassword",
                        "device_info": {"userAgent": user_agent}
                    }
                    
                    try:
                        response = await client.post(
                            f"{self.base_url}/api/v1/login",
                            json=login_data,
                            headers={"User-Agent": user_agent}
                        )
                        
                        if response.status_code == 429:
                            result.rate_limited_requests += 1
                            if not result.rate_limit_triggered:
                                result.rate_limit_triggered = True
                                result.add_finding("IP-based rate limiting appears to be active")
                        elif response.status_code == 200:
                            result.successful_requests += 1
                        else:
                            result.error_requests += 1
                            
                    except Exception as e:
                        result.error_requests += 1
                    
                    await asyncio.sleep(0.1)
        
        if result.rate_limit_triggered:
            result.add_finding("✅ IP-based rate limiting detected")
        else:
            result.add_finding("⚠️ IP-based rate limiting not clearly detected")
            result.add_recommendation("Implement IP-based rate limiting")
        
        result.finalize()
        self.results.append(result)
    
    async def test_progressive_delays(self):
        """Test progressive delay mechanisms."""
        result = RateLimitTestResult("Progressive Delay Testing")
        
        login_data = {
            "email": "delay_test@example.com",
            "password": "wrongpassword",
            "device_info": {"userAgent": "DelayTest"}
        }
        
        response_times = []
        
        async with httpx.AsyncClient(timeout=60.0) as client:
            for i in range(10):  # 10 failed login attempts
                result.total_requests += 1
                start_time = time.time()
                
                try:
                    response = await client.post(
                        f"{self.base_url}/api/v1/login",
                        json=login_data
                    )
                    
                    response_time = time.time() - start_time
                    response_times.append(response_time)
                    result.response_times.append(response_time)
                    
                    if response.status_code == 429:
                        result.rate_limited_requests += 1
                    elif response.status_code == 200:
                        result.successful_requests += 1
                    else:
                        result.error_requests += 1
                    
                    # Check for increasing delays
                    if i >= 3:  # After a few attempts
                        recent_avg = sum(response_times[-3:]) / 3
                        early_avg = sum(response_times[:3]) / 3
                        
                        if recent_avg > early_avg * 1.5:  # 50% increase
                            result.progressive_delays_detected = True
                            result.add_finding(f"Progressive delay detected: {recent_avg:.2f}s vs {early_avg:.2f}s")
                    
                except Exception as e:
                    result.error_requests += 1
                    result.add_finding(f"Request error: {str(e)}")
                
                await asyncio.sleep(1)  # Wait between attempts
        
        if result.progressive_delays_detected:
            result.add_finding("✅ Progressive delay mechanism is working")
        else:
            result.add_finding("⚠️ No progressive delays detected")
            result.add_recommendation("Implement progressive delays for failed attempts")
        
        result.finalize()
        self.results.append(result)
    
    async def test_rate_limit_recovery(self):
        """Test rate limit recovery after waiting."""
        result = RateLimitTestResult("Rate Limit Recovery")
        
        login_data = {
            "email": "recovery_test@example.com",
            "password": "wrongpassword",
            "device_info": {"userAgent": "RecoveryTest"}
        }
        
        async with httpx.AsyncClient(timeout=30.0) as client:
            # First, trigger rate limiting
            for i in range(20):
                result.total_requests += 1
                try:
                    response = await client.post(
                        f"{self.base_url}/api/v1/login",
                        json=login_data
                    )
                    
                    if response.status_code == 429:
                        result.rate_limited_requests += 1
                        result.rate_limit_triggered = True
                        result.add_finding(f"Rate limit triggered at request {i + 1}")
                        break
                    else:
                        result.successful_requests += 1
                        
                except Exception as e:
                    result.error_requests += 1
                
                await asyncio.sleep(0.1)
            
            if result.rate_limit_triggered:
                result.add_finding("Waiting 60 seconds for rate limit recovery...")
                await asyncio.sleep(60)  # Wait for rate limit to reset
                
                # Try again after waiting
                try:
                    response = await client.post(
                        f"{self.base_url}/api/v1/login",
                        json=login_data
                    )
                    
                    result.total_requests += 1
                    
                    if response.status_code != 429:
                        result.successful_requests += 1
                        result.add_finding("✅ Rate limit recovery successful")
                    else:
                        result.rate_limited_requests += 1
                        result.add_finding("⚠️ Rate limit did not recover after 60 seconds")
                        result.add_recommendation("Review rate limit reset timing")
                        
                except Exception as e:
                    result.error_requests += 1
                    result.add_finding(f"Recovery test error: {str(e)}")
            else:
                result.add_finding("Could not trigger rate limiting for recovery test")
        
        result.finalize()
        self.results.append(result)
    
    def generate_report(self) -> Dict[str, Any]:
        """Generate comprehensive rate limiting test report."""
        total_tests = len(self.results)
        passed_tests = len([r for r in self.results if r.rate_limit_triggered])
        
        # Calculate overall scores
        rate_limiting_score = (passed_tests / total_tests * 100) if total_tests > 0 else 0
        
        # Collect all findings and recommendations
        all_findings = []
        all_recommendations = []
        
        for result in self.results:
            all_findings.extend(result.findings)
            all_recommendations.extend(result.recommendations)
        
        return {
            "summary": {
                "timestamp": datetime.utcnow().isoformat(),
                "total_tests": total_tests,
                "tests_with_rate_limiting": passed_tests,
                "rate_limiting_coverage": rate_limiting_score,
                "total_requests_made": sum(r.total_requests for r in self.results),
                "total_rate_limited": sum(r.rate_limited_requests for r in self.results)
            },
            "test_results": [result.to_dict() for result in self.results],
            "findings": all_findings,
            "recommendations": list(set(all_recommendations)),  # Remove duplicates
            "compliance_assessment": {
                "owasp_asvs_2_2": rate_limiting_score >= 80,
                "nist_sp_800_53": rate_limiting_score >= 70,
                "ddos_protection": any(r.rate_limit_triggered for r in self.results)
            }
        }


async def main():
    """Main function to run rate limiting tests."""
    print("🚦 Rate Limiting and DDoS Protection Test Suite")
    print("=" * 60)
    
    tester = RateLimitTester()
    report = await tester.run_all_tests()
    
    # Print summary
    print("\n" + "=" * 60)
    print("📊 RATE LIMITING TEST RESULTS")
    print("=" * 60)
    
    summary = report["summary"]
    print(f"Total Tests: {summary['total_tests']}")
    print(f"Tests with Rate Limiting: {summary['tests_with_rate_limiting']}")
    print(f"Rate Limiting Coverage: {summary['rate_limiting_coverage']:.1f}%")
    print(f"Total Requests Made: {summary['total_requests_made']}")
    print(f"Total Rate Limited: {summary['total_rate_limited']}")
    
    # Print key findings
    print("\n🔍 KEY FINDINGS:")
    for finding in report["findings"][:10]:  # Show first 10 findings
        print(f"  • {finding}")
    
    # Print recommendations
    print("\n🎯 RECOMMENDATIONS:")
    for rec in report["recommendations"]:
        print(f"  • {rec}")
    
    # Print compliance assessment
    print("\n📋 COMPLIANCE ASSESSMENT:")
    compliance = report["compliance_assessment"]
    for standard, compliant in compliance.items():
        status = "✅ COMPLIANT" if compliant else "❌ NON-COMPLIANT"
        print(f"  {standard.upper()}: {status}")
    
    # Save detailed report
    report_file = Path(__file__).parent / f"rate_limiting_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(report_file, 'w') as f:
        json.dump(report, f, indent=2, default=str)
    
    print(f"\n📄 Detailed report saved to: {report_file}")
    
    # Return exit code
    if summary['rate_limiting_coverage'] >= 80:
        print("\n✅ Rate limiting tests passed!")
        return 0
    else:
        print("\n⚠️ Rate limiting coverage insufficient!")
        return 1


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)