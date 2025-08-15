#!/usr/bin/env python3
"""
Security Assessment Suite for Custom Authentication System

This module performs comprehensive security testing including vulnerability scanning,
penetration testing, and security compliance validation.
"""

import asyncio
import json
import time
import logging
import hashlib
import secrets
import string
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass
import aiohttp
import ssl
import socket
from urllib.parse import urljoin, urlparse

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@dataclass
class SecurityTestResult:
    """Security test result data structure"""
    test_name: str
    severity: str  # 'low', 'medium', 'high', 'critical'
    success: bool
    vulnerability_found: bool
    description: str
    recommendation: Optional[str] = None
    evidence: Optional[Dict] = None

@dataclass
class SecurityAssessmentReport:
    """Complete security assessment report"""
    total_tests: int
    vulnerabilities_found: int
    critical_issues: int
    high_issues: int
    medium_issues: int
    low_issues: int
    overall_score: float
    compliance_status: str
    test_results: List[SecurityTestResult]

class SecurityAssessmentSuite:
    """Comprehensive security assessment suite"""
    
    def __init__(self, base_url: str = "http://localhost:8000"):
        self.base_url = base_url
        self.session = None
        self.test_results: List[SecurityTestResult] = []
        
    async def __aenter__(self):
        self.session = aiohttp.ClientSession()
        return self
        
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.session:
            await self.session.close()
    
    async def test_sql_injection_vulnerabilities(self) -> SecurityTestResult:
        """Test for SQL injection vulnerabilities"""
        try:
            # Test SQL injection in login endpoint
            sql_payloads = [
                "' OR '1'='1",
                "'; DROP TABLE users; --",
                "' UNION SELECT * FROM users --",
                "admin'--",
                "' OR 1=1 --"
            ]
            
            vulnerabilities_found = []
            
            for payload in sql_payloads:
                test_data = {
                    "email": f"test{payload}@example.com",
                    "password": f"password{payload}",
                    "device_info": {"device_id": "security_test"}
                }
                
                try:
                    async with self.session.post(
                        f"{self.base_url}/api/v1/login",
                        json=test_data,
                        timeout=10
                    ) as response:
                        response_text = await response.text()
                        
                        # Check for SQL error messages
                        sql_errors = [
                            "sql syntax",
                            "mysql_fetch",
                            "postgresql",
                            "ora-",
                            "sqlite",
                            "syntax error"
                        ]
                        
                        if any(error in response_text.lower() for error in sql_errors):
                            vulnerabilities_found.append({
                                "payload": payload,
                                "response": response_text[:200]
                            })
                        
                        # Check for unexpected success (potential bypass)
                        if response.status == 200:
                            response_data = await response.json()
                            if response_data.get("success") and response_data.get("access_token"):
                                vulnerabilities_found.append({
                                    "payload": payload,
                                    "type": "authentication_bypass",
                                    "response": response_data
                                })
                
                except asyncio.TimeoutError:
                    # Timeout might indicate SQL injection causing database issues
                    vulnerabilities_found.append({
                        "payload": payload,
                        "type": "timeout_potential_sqli"
                    })
                except Exception:
                    continue
            
            return SecurityTestResult(
                test_name="sql_injection_test",
                severity="critical" if vulnerabilities_found else "low",
                success=True,
                vulnerability_found=len(vulnerabilities_found) > 0,
                description=f"SQL injection test completed. Found {len(vulnerabilities_found)} potential vulnerabilities.",
                recommendation="Use parameterized queries and input validation" if vulnerabilities_found else None,
                evidence={"vulnerabilities": vulnerabilities_found} if vulnerabilities_found else None
            )
            
        except Exception as e:
            return SecurityTestResult(
                test_name="sql_injection_test",
                severity="medium",
                success=False,
                vulnerability_found=False,
                description=f"SQL injection test failed: {str(e)}"
            )
    
    async def test_authentication_bypass(self) -> SecurityTestResult:
        """Test for authentication bypass vulnerabilities"""
        try:
            bypass_attempts = []
            
            # Test 1: Empty credentials
            try:
                async with self.session.post(
                    f"{self.base_url}/api/v1/login",
                    json={"email": "", "password": "", "device_info": {}}
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        if data.get("success"):
                            bypass_attempts.append("empty_credentials")
            except:
                pass
            
            # Test 2: Null values
            try:
                async with self.session.post(
                    f"{self.base_url}/api/v1/login",
                    json={"email": None, "password": None, "device_info": {}}
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        if data.get("success"):
                            bypass_attempts.append("null_credentials")
            except:
                pass
            
            # Test 3: Array injection
            try:
                async with self.session.post(
                    f"{self.base_url}/api/v1/login",
                    json={"email": ["admin@example.com"], "password": ["password"], "device_info": {}}
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        if data.get("success"):
                            bypass_attempts.append("array_injection")
            except:
                pass
            
            # Test 4: JWT manipulation (if we can get a token first)
            try:
                # First, try to get a valid token
                test_user = {
                    "email": "security_test@example.com",
                    "password": "SecurityTest123!",
                    "device_info": {"device_id": "security_test"}
                }
                
                # Register test user
                async with self.session.post(
                    f"{self.base_url}/api/v1/register",
                    json=test_user
                ) as reg_response:
                    pass  # Ignore if already exists
                
                # Login to get token
                async with self.session.post(
                    f"{self.base_url}/api/v1/login",
                    json=test_user
                ) as login_response:
                    if login_response.status == 200:
                        login_data = await login_response.json()
                        token = login_data.get("access_token")
                        
                        if token:
                            # Test manipulated token
                            manipulated_token = token[:-5] + "AAAAA"  # Change last 5 chars
                            
                            async with self.session.post(
                                f"{self.base_url}/api/v1/validate-session",
                                json={"access_token": manipulated_token}
                            ) as validate_response:
                                if validate_response.status == 200:
                                    validate_data = await validate_response.json()
                                    if validate_data.get("valid"):
                                        bypass_attempts.append("jwt_manipulation")
            except:
                pass
            
            return SecurityTestResult(
                test_name="authentication_bypass_test",
                severity="critical" if bypass_attempts else "low",
                success=True,
                vulnerability_found=len(bypass_attempts) > 0,
                description=f"Authentication bypass test completed. Found {len(bypass_attempts)} potential bypasses.",
                recommendation="Implement proper input validation and authentication checks" if bypass_attempts else None,
                evidence={"bypass_methods": bypass_attempts} if bypass_attempts else None
            )
            
        except Exception as e:
            return SecurityTestResult(
                test_name="authentication_bypass_test",
                severity="medium",
                success=False,
                vulnerability_found=False,
                description=f"Authentication bypass test failed: {str(e)}"
            )
    
    async def test_session_security(self) -> SecurityTestResult:
        """Test session security implementation"""
        try:
            issues_found = []
            
            # Test 1: Session fixation
            try:
                # Create a session
                test_user = {
                    "email": "session_test@example.com",
                    "password": "SessionTest123!",
                    "device_info": {"device_id": "session_test"}
                }
                
                # Register user
                async with self.session.post(
                    f"{self.base_url}/api/v1/register",
                    json=test_user
                ) as reg_response:
                    pass
                
                # Login to get session
                async with self.session.post(
                    f"{self.base_url}/api/v1/login",
                    json=test_user
                ) as login_response:
                    if login_response.status == 200:
                        login_data = await login_response.json()
                        session_id = login_data.get("session_id")
                        access_token = login_data.get("access_token")
                        
                        if session_id and access_token:
                            # Test if session ID changes after login (should change)
                            # This is a simplified test - in real scenario, we'd need to track session IDs
                            
                            # Test concurrent sessions
                            async with self.session.post(
                                f"{self.base_url}/api/v1/login",
                                json=test_user
                            ) as second_login:
                                if second_login.status == 200:
                                    second_data = await second_login.json()
                                    second_session = second_data.get("session_id")
                                    
                                    # Both sessions should be valid (up to limit)
                                    if session_id == second_session:
                                        issues_found.append("session_id_reuse")
            except:
                pass
            
            # Test 2: Session timeout
            try:
                # This would require waiting or manipulating time
                # For now, just check if there's a reasonable expiration
                pass
            except:
                pass
            
            # Test 3: Session invalidation on logout
            try:
                # Login first
                async with self.session.post(
                    f"{self.base_url}/api/v1/login",
                    json=test_user
                ) as login_response:
                    if login_response.status == 200:
                        login_data = await login_response.json()
                        session_id = login_data.get("session_id")
                        access_token = login_data.get("access_token")
                        
                        if session_id and access_token:
                            # Logout
                            async with self.session.post(
                                f"{self.base_url}/api/v1/logout",
                                json={"session_id": session_id}
                            ) as logout_response:
                                if logout_response.status == 200:
                                    # Try to use the token after logout
                                    async with self.session.post(
                                        f"{self.base_url}/api/v1/validate-session",
                                        json={"access_token": access_token}
                                    ) as validate_response:
                                        if validate_response.status == 200:
                                            validate_data = await validate_response.json()
                                            if validate_data.get("valid"):
                                                issues_found.append("session_not_invalidated_on_logout")
            except:
                pass
            
            return SecurityTestResult(
                test_name="session_security_test",
                severity="high" if issues_found else "low",
                success=True,
                vulnerability_found=len(issues_found) > 0,
                description=f"Session security test completed. Found {len(issues_found)} issues.",
                recommendation="Implement proper session management with secure invalidation" if issues_found else None,
                evidence={"issues": issues_found} if issues_found else None
            )
            
        except Exception as e:
            return SecurityTestResult(
                test_name="session_security_test",
                severity="medium",
                success=False,
                vulnerability_found=False,
                description=f"Session security test failed: {str(e)}"
            )
    
    async def test_rate_limiting_bypass(self) -> SecurityTestResult:
        """Test rate limiting implementation and bypass attempts"""
        try:
            bypass_methods = []
            
            # Test 1: Basic rate limiting
            requests_made = 0
            rate_limited = False
            
            for i in range(20):  # Try 20 requests rapidly
                try:
                    async with self.session.post(
                        f"{self.base_url}/api/v1/login",
                        json={
                            "email": f"ratetest{i}@example.com",
                            "password": "wrongpassword",
                            "device_info": {"device_id": f"rate_test_{i}"}
                        },
                        timeout=5
                    ) as response:
                        requests_made += 1
                        if response.status == 429:  # Too Many Requests
                            rate_limited = True
                            break
                except asyncio.TimeoutError:
                    break
                except:
                    continue
            
            if not rate_limited and requests_made >= 10:
                bypass_methods.append("no_rate_limiting")
            
            # Test 2: IP rotation bypass (simulated with different user agents)
            if rate_limited:
                try:
                    headers = {"User-Agent": "BypassBot/1.0"}
                    async with self.session.post(
                        f"{self.base_url}/api/v1/login",
                        json={
                            "email": "bypass@example.com",
                            "password": "wrongpassword",
                            "device_info": {"device_id": "bypass_test"}
                        },
                        headers=headers
                    ) as response:
                        if response.status != 429:
                            bypass_methods.append("user_agent_bypass")
                except:
                    pass
            
            # Test 3: Distributed requests (different endpoints)
            try:
                endpoints_tested = 0
                for endpoint in ["/api/v1/login", "/api/v1/register", "/api/v1/send-password-reset"]:
                    try:
                        async with self.session.post(
                            f"{self.base_url}{endpoint}",
                            json={
                                "email": "distributed@example.com",
                                "password": "test",
                                "device_info": {"device_id": "distributed_test"}
                            },
                            timeout=5
                        ) as response:
                            endpoints_tested += 1
                            if response.status != 429:
                                continue
                    except:
                        continue
                
                if endpoints_tested > 5:  # If we can hit multiple endpoints without rate limiting
                    bypass_methods.append("endpoint_distribution_bypass")
            except:
                pass
            
            return SecurityTestResult(
                test_name="rate_limiting_bypass_test",
                severity="medium" if bypass_methods else "low",
                success=True,
                vulnerability_found=len(bypass_methods) > 0,
                description=f"Rate limiting test completed. Found {len(bypass_methods)} potential bypasses.",
                recommendation="Implement comprehensive rate limiting across all endpoints and IP ranges" if bypass_methods else None,
                evidence={"bypass_methods": bypass_methods, "rate_limited": rate_limited} if bypass_methods else None
            )
            
        except Exception as e:
            return SecurityTestResult(
                test_name="rate_limiting_bypass_test",
                severity="medium",
                success=False,
                vulnerability_found=False,
                description=f"Rate limiting test failed: {str(e)}"
            )
    
    async def test_password_security(self) -> SecurityTestResult:
        """Test password security implementation"""
        try:
            issues_found = []
            
            # Test 1: Weak password acceptance
            weak_passwords = [
                "123456",
                "password",
                "admin",
                "test",
                "qwerty",
                "abc123"
            ]
            
            for weak_password in weak_passwords:
                try:
                    test_data = {
                        "email": f"weak_{weak_password}@example.com",
                        "password": weak_password,
                        "device_info": {"device_id": "weak_password_test"}
                    }
                    
                    async with self.session.post(
                        f"{self.base_url}/api/v1/register",
                        json=test_data
                    ) as response:
                        if response.status == 200:
                            data = await response.json()
                            if data.get("success"):
                                issues_found.append(f"weak_password_accepted_{weak_password}")
                except:
                    continue
            
            # Test 2: Password enumeration
            try:
                # Try to register with existing email
                async with self.session.post(
                    f"{self.base_url}/api/v1/register",
                    json={
                        "email": "existing@example.com",
                        "password": "TestPassword123!",
                        "device_info": {"device_id": "enum_test"}
                    }
                ) as first_response:
                    first_data = await first_response.text()
                
                # Try again with same email
                async with self.session.post(
                    f"{self.base_url}/api/v1/register",
                    json={
                        "email": "existing@example.com",
                        "password": "DifferentPassword123!",
                        "device_info": {"device_id": "enum_test2"}
                    }
                ) as second_response:
                    second_data = await second_response.text()
                
                # Check if responses are different (potential enumeration)
                if first_data != second_data and "exists" in second_data.lower():
                    issues_found.append("email_enumeration_possible")
            except:
                pass
            
            # Test 3: Password reset enumeration
            try:
                # Test with non-existent email
                async with self.session.post(
                    f"{self.base_url}/api/v1/send-password-reset",
                    json={"email": "nonexistent12345@example.com"}
                ) as response:
                    nonexistent_response = await response.text()
                
                # Test with potentially existing email
                async with self.session.post(
                    f"{self.base_url}/api/v1/send-password-reset",
                    json={"email": "admin@example.com"}
                ) as response:
                    existing_response = await response.text()
                
                # Responses should be the same to prevent enumeration
                if nonexistent_response != existing_response:
                    issues_found.append("password_reset_enumeration")
            except:
                pass
            
            return SecurityTestResult(
                test_name="password_security_test",
                severity="medium" if issues_found else "low",
                success=True,
                vulnerability_found=len(issues_found) > 0,
                description=f"Password security test completed. Found {len(issues_found)} issues.",
                recommendation="Implement strong password policies and prevent enumeration attacks" if issues_found else None,
                evidence={"issues": issues_found} if issues_found else None
            )
            
        except Exception as e:
            return SecurityTestResult(
                test_name="password_security_test",
                severity="medium",
                success=False,
                vulnerability_found=False,
                description=f"Password security test failed: {str(e)}"
            )
    
    async def test_input_validation(self) -> SecurityTestResult:
        """Test input validation and sanitization"""
        try:
            vulnerabilities_found = []
            
            # Test 1: XSS payloads
            xss_payloads = [
                "<script>alert('xss')</script>",
                "javascript:alert('xss')",
                "<img src=x onerror=alert('xss')>",
                "';alert('xss');//"
            ]
            
            for payload in xss_payloads:
                try:
                    test_data = {
                        "email": f"xss{payload}@example.com",
                        "password": f"password{payload}",
                        "device_info": {"device_id": f"xss_test_{payload}"}
                    }
                    
                    async with self.session.post(
                        f"{self.base_url}/api/v1/register",
                        json=test_data
                    ) as response:
                        response_text = await response.text()
                        
                        # Check if payload is reflected in response
                        if payload in response_text:
                            vulnerabilities_found.append({
                                "type": "xss_reflection",
                                "payload": payload
                            })
                except:
                    continue
            
            # Test 2: Command injection
            command_payloads = [
                "; ls -la",
                "| whoami",
                "&& cat /etc/passwd",
                "`id`"
            ]
            
            for payload in command_payloads:
                try:
                    test_data = {
                        "email": f"cmd{payload}@example.com",
                        "password": "password",
                        "device_info": {"device_id": f"cmd_test_{payload}"}
                    }
                    
                    async with self.session.post(
                        f"{self.base_url}/api/v1/register",
                        json=test_data,
                        timeout=10
                    ) as response:
                        response_text = await response.text()
                        
                        # Check for command execution indicators
                        if any(indicator in response_text.lower() for indicator in ["root:", "uid=", "gid="]):
                            vulnerabilities_found.append({
                                "type": "command_injection",
                                "payload": payload
                            })
                except asyncio.TimeoutError:
                    vulnerabilities_found.append({
                        "type": "potential_command_injection_timeout",
                        "payload": payload
                    })
                except:
                    continue
            
            # Test 3: Path traversal
            path_payloads = [
                "../../../etc/passwd",
                "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
                "....//....//....//etc/passwd"
            ]
            
            for payload in path_payloads:
                try:
                    # Test in various fields
                    test_data = {
                        "email": f"path@example.com",
                        "password": payload,
                        "device_info": {"device_id": payload}
                    }
                    
                    async with self.session.post(
                        f"{self.base_url}/api/v1/register",
                        json=test_data
                    ) as response:
                        response_text = await response.text()
                        
                        # Check for file content indicators
                        if any(indicator in response_text.lower() for indicator in ["root:", "localhost", "[users]"]):
                            vulnerabilities_found.append({
                                "type": "path_traversal",
                                "payload": payload
                            })
                except:
                    continue
            
            return SecurityTestResult(
                test_name="input_validation_test",
                severity="high" if vulnerabilities_found else "low",
                success=True,
                vulnerability_found=len(vulnerabilities_found) > 0,
                description=f"Input validation test completed. Found {len(vulnerabilities_found)} vulnerabilities.",
                recommendation="Implement comprehensive input validation and sanitization" if vulnerabilities_found else None,
                evidence={"vulnerabilities": vulnerabilities_found} if vulnerabilities_found else None
            )
            
        except Exception as e:
            return SecurityTestResult(
                test_name="input_validation_test",
                severity="medium",
                success=False,
                vulnerability_found=False,
                description=f"Input validation test failed: {str(e)}"
            )
    
    async def test_ssl_tls_configuration(self) -> SecurityTestResult:
        """Test SSL/TLS configuration"""
        try:
            issues_found = []
            
            # Parse URL to get host and port
            parsed_url = urlparse(self.base_url)
            host = parsed_url.hostname
            port = parsed_url.port or (443 if parsed_url.scheme == 'https' else 80)
            
            if parsed_url.scheme == 'https':
                try:
                    # Test SSL/TLS configuration
                    context = ssl.create_default_context()
                    
                    with socket.create_connection((host, port), timeout=10) as sock:
                        with context.wrap_socket(sock, server_hostname=host) as ssock:
                            # Get certificate info
                            cert = ssock.getpeercert()
                            cipher = ssock.cipher()
                            version = ssock.version()
                            
                            # Check TLS version
                            if version in ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']:
                                issues_found.append(f"weak_tls_version_{version}")
                            
                            # Check cipher strength
                            if cipher and len(cipher) >= 3:
                                cipher_name = cipher[0]
                                if any(weak in cipher_name.upper() for weak in ['RC4', 'DES', 'MD5']):
                                    issues_found.append(f"weak_cipher_{cipher_name}")
                            
                            # Check certificate validity
                            if cert:
                                # This is a basic check - in production, you'd want more thorough validation
                                if 'subject' not in cert:
                                    issues_found.append("invalid_certificate")
                
                except Exception as ssl_error:
                    issues_found.append(f"ssl_connection_error_{str(ssl_error)}")
            else:
                # HTTP instead of HTTPS
                issues_found.append("no_ssl_encryption")
            
            return SecurityTestResult(
                test_name="ssl_tls_configuration_test",
                severity="high" if "no_ssl_encryption" in issues_found else ("medium" if issues_found else "low"),
                success=True,
                vulnerability_found=len(issues_found) > 0,
                description=f"SSL/TLS configuration test completed. Found {len(issues_found)} issues.",
                recommendation="Use HTTPS with strong TLS configuration" if issues_found else None,
                evidence={"issues": issues_found} if issues_found else None
            )
            
        except Exception as e:
            return SecurityTestResult(
                test_name="ssl_tls_configuration_test",
                severity="medium",
                success=False,
                vulnerability_found=False,
                description=f"SSL/TLS test failed: {str(e)}"
            )
    
    async def run_security_assessment(self) -> SecurityAssessmentReport:
        """Run complete security assessment"""
        logger.info("Starting comprehensive security assessment...")
        
        # Security test functions
        security_tests = [
            self.test_sql_injection_vulnerabilities,
            self.test_authentication_bypass,
            self.test_session_security,
            self.test_rate_limiting_bypass,
            self.test_password_security,
            self.test_input_validation,
            self.test_ssl_tls_configuration
        ]
        
        # Run all security tests
        for test_func in security_tests:
            try:
                result = await test_func()
                self.test_results.append(result)
                logger.info(f"Security test {result.test_name}: {'VULNERABLE' if result.vulnerability_found else 'SECURE'}")
                if result.vulnerability_found:
                    logger.warning(f"  Severity: {result.severity.upper()}")
                    logger.warning(f"  Description: {result.description}")
            except Exception as e:
                logger.error(f"Security test {test_func.__name__} failed with exception: {e}")
        
        # Calculate security metrics
        total_tests = len(self.test_results)
        vulnerabilities_found = sum(1 for r in self.test_results if r.vulnerability_found)
        
        # Count by severity
        critical_issues = sum(1 for r in self.test_results if r.vulnerability_found and r.severity == "critical")
        high_issues = sum(1 for r in self.test_results if r.vulnerability_found and r.severity == "high")
        medium_issues = sum(1 for r in self.test_results if r.vulnerability_found and r.severity == "medium")
        low_issues = sum(1 for r in self.test_results if r.vulnerability_found and r.severity == "low")
        
        # Calculate overall security score (0-100)
        if total_tests == 0:
            overall_score = 0
        else:
            # Weight by severity: critical=10, high=7, medium=4, low=1
            total_weight = critical_issues * 10 + high_issues * 7 + medium_issues * 4 + low_issues * 1
            max_possible_weight = total_tests * 10
            overall_score = max(0, 100 - (total_weight / max_possible_weight * 100)) if max_possible_weight > 0 else 100
        
        # Determine compliance status
        if critical_issues > 0:
            compliance_status = "CRITICAL_ISSUES_FOUND"
        elif high_issues > 0:
            compliance_status = "HIGH_RISK"
        elif medium_issues > 2:
            compliance_status = "MEDIUM_RISK"
        elif vulnerabilities_found > 0:
            compliance_status = "LOW_RISK"
        else:
            compliance_status = "COMPLIANT"
        
        return SecurityAssessmentReport(
            total_tests=total_tests,
            vulnerabilities_found=vulnerabilities_found,
            critical_issues=critical_issues,
            high_issues=high_issues,
            medium_issues=medium_issues,
            low_issues=low_issues,
            overall_score=overall_score,
            compliance_status=compliance_status,
            test_results=self.test_results
        )

async def main():
    """Main security assessment execution"""
    print("🔒 Starting Security Assessment Suite")
    print("=" * 60)
    
    async with SecurityAssessmentSuite() as assessor:
        report = await assessor.run_security_assessment()
        
        # Print security assessment report
        print("\n🛡️  SECURITY ASSESSMENT REPORT")
        print("=" * 60)
        print(f"Overall Security Score: {report.overall_score:.1f}/100")
        print(f"Compliance Status: {report.compliance_status}")
        print(f"Total Tests: {report.total_tests}")
        print(f"Vulnerabilities Found: {report.vulnerabilities_found}")
        print(f"  Critical: {report.critical_issues}")
        print(f"  High: {report.high_issues}")
        print(f"  Medium: {report.medium_issues}")
        print(f"  Low: {report.low_issues}")
        
        print("\n🔍 DETAILED SECURITY TEST RESULTS")
        print("=" * 60)
        for test in report.test_results:
            status = "🚨 VULNERABLE" if test.vulnerability_found else "✅ SECURE"
            severity_icon = {
                "critical": "🔴",
                "high": "🟠", 
                "medium": "🟡",
                "low": "🟢"
            }.get(test.severity, "⚪")
            
            print(f"{status} {severity_icon} {test.test_name}")
            print(f"    {test.description}")
            if test.recommendation:
                print(f"    💡 Recommendation: {test.recommendation}")
            if test.evidence:
                print(f"    📋 Evidence: {json.dumps(test.evidence, indent=6)}")
        
        # Save detailed report
        report_data = {
            "summary": {
                "overall_score": report.overall_score,
                "compliance_status": report.compliance_status,
                "total_tests": report.total_tests,
                "vulnerabilities_found": report.vulnerabilities_found,
                "critical_issues": report.critical_issues,
                "high_issues": report.high_issues,
                "medium_issues": report.medium_issues,
                "low_issues": report.low_issues
            },
            "test_results": [
                {
                    "test_name": test.test_name,
                    "severity": test.severity,
                    "success": test.success,
                    "vulnerability_found": test.vulnerability_found,
                    "description": test.description,
                    "recommendation": test.recommendation,
                    "evidence": test.evidence
                }
                for test in report.test_results
            ]
        }
        
        with open("security_assessment_report.json", "w") as f:
            json.dump(report_data, f, indent=2, default=str)
        
        print(f"\n📄 Detailed report saved to security_assessment_report.json")
        
        # Determine if system passes security assessment
        security_passed = (
            report.critical_issues == 0 and
            report.high_issues <= 1 and
            report.overall_score >= 70
        )
        
        if security_passed:
            print("\n🎉 SECURITY ASSESSMENT PASSED - System meets security requirements!")
            return 0
        else:
            print("\n⚠️  SECURITY ASSESSMENT FAILED - Critical security issues must be addressed!")
            return 1

if __name__ == "__main__":
    exit_code = asyncio.run(main())
    exit(exit_code)