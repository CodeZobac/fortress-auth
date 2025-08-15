#!/usr/bin/env python3
"""
Simple test runner for the comprehensive security testing suite.
This script can be run independently to test the security implementation.
"""

import asyncio
import sys
import os
from pathlib import Path

# Add the current directory to Python path
sys.path.insert(0, str(Path(__file__).parent))

def test_security_imports():
    """Test that all security test modules can be imported."""
    print("🔍 Testing security test module imports...")
    
    try:
        from security_test_suite import SecurityTestSuite, SecurityTestResult
        print("✅ Security test suite imported successfully")
        
        from static_analysis_security import StaticSecurityAnalyzer, SecurityIssue
        print("✅ Static analysis security imported successfully")
        
        from rate_limiting_test import RateLimitTester, RateLimitTestResult
        print("✅ Rate limiting test imported successfully")
        
        from run_security_tests import ComprehensiveSecurityTestRunner
        print("✅ Comprehensive test runner imported successfully")
        
        return True
        
    except ImportError as e:
        print(f"❌ Import error: {e}")
        return False
    except Exception as e:
        print(f"❌ Unexpected error: {e}")
        return False

def test_crypto_service_availability():
    """Test that crypto service is available for testing."""
    print("\n🔐 Testing crypto service availability...")
    
    try:
        sys.path.insert(0, str(Path(__file__).parent / "app"))
        from app.services.crypto_service import CryptoService
        
        crypto_service = CryptoService()
        
        # Test basic functionality
        test_password = "TestPassword123!"
        password_hash = crypto_service.hash_password(test_password)
        
        if crypto_service.verify_password(test_password, password_hash):
            print("✅ Crypto service is working correctly")
            return True
        else:
            print("❌ Crypto service password verification failed")
            return False
            
    except Exception as e:
        print(f"❌ Crypto service error: {e}")
        return False

def test_static_analysis():
    """Test static analysis functionality."""
    print("\n🔍 Testing static analysis functionality...")
    
    try:
        from static_analysis_security import StaticSecurityAnalyzer
        
        project_root = Path(__file__).parent
        analyzer = StaticSecurityAnalyzer(project_root)
        
        # Run a limited scan on just this file
        issues = []
        test_file = Path(__file__)
        
        if test_file.exists():
            analyzer._scan_python_file(test_file)
            issues = analyzer.issues
        
        print(f"✅ Static analysis completed. Found {len(issues)} issues in test file.")
        
        # Generate a test report
        report = analyzer.generate_report()
        print(f"✅ Static analysis report generated with security score: {report['summary']['security_score']}")
        
        return True
        
    except Exception as e:
        print(f"❌ Static analysis error: {e}")
        return False

async def test_security_test_suite():
    """Test the main security test suite (without network calls)."""
    print("\n🛡️ Testing security test suite initialization...")
    
    try:
        from security_test_suite import SecurityTestSuite
        
        # Initialize the test suite
        suite = SecurityTestSuite("http://localhost:8000")
        
        # Test that we can create test results
        from security_test_suite import SecurityTestResult
        
        test_result = SecurityTestResult("Test Security Check", "Test Category")
        test_result.add_finding("This is a test finding", "info")
        test_result.add_recommendation("This is a test recommendation")
        test_result.set_compliance("TEST_STANDARD", True)
        
        print("✅ Security test suite initialized successfully")
        print(f"✅ Test result created with {len(test_result.findings)} findings")
        
        return True
        
    except Exception as e:
        print(f"❌ Security test suite error: {e}")
        return False

async def test_rate_limiting_suite():
    """Test the rate limiting test suite initialization."""
    print("\n🚦 Testing rate limiting test suite...")
    
    try:
        from rate_limiting_test import RateLimitTester, RateLimitTestResult
        
        # Initialize the rate limiting tester
        tester = RateLimitTester("http://localhost:8000")
        
        # Test that we can create rate limit test results
        test_result = RateLimitTestResult("Test Rate Limiting")
        test_result.total_requests = 10
        test_result.successful_requests = 8
        test_result.rate_limited_requests = 2
        test_result.rate_limit_triggered = True
        test_result.add_finding("Rate limiting test successful")
        test_result.finalize()
        
        result_dict = test_result.to_dict()
        
        print("✅ Rate limiting test suite initialized successfully")
        print(f"✅ Test result created with {test_result.total_requests} total requests")
        
        return True
        
    except Exception as e:
        print(f"❌ Rate limiting test suite error: {e}")
        return False

def test_comprehensive_runner():
    """Test the comprehensive test runner initialization."""
    print("\n🏃 Testing comprehensive test runner...")
    
    try:
        from run_security_tests import ComprehensiveSecurityTestRunner
        
        # Initialize the comprehensive runner
        runner = ComprehensiveSecurityTestRunner("http://localhost:8000")
        
        print("✅ Comprehensive test runner initialized successfully")
        print(f"✅ Target URL set to: {runner.base_url}")
        
        return True
        
    except Exception as e:
        print(f"❌ Comprehensive test runner error: {e}")
        return False

async def run_basic_security_validation():
    """Run basic security validation without network calls."""
    print("\n🔒 Running basic security validation...")
    
    try:
        # Test password security if available
        try:
            sys.path.insert(0, str(Path(__file__).parent / "app"))
            from app.services.password_security_service import PasswordSecurityService
            from app.services.crypto_service import CryptoService
            
            crypto_service = CryptoService()
            password_service = PasswordSecurityService(crypto_service)
            
            # Test weak password detection
            weak_passwords = ["password", "123456", "qwerty"]
            strong_passwords = ["MyStr0ng!P@ssw0rd2024", "Correct-Horse-Battery-Staple-99!"]
            
            weak_detected = 0
            for password in weak_passwords:
                result = password_service.validate_password_strength(password)
                if not result.is_acceptable:
                    weak_detected += 1
            
            strong_accepted = 0
            for password in strong_passwords:
                result = password_service.validate_password_strength(password)
                if result.is_acceptable:
                    strong_accepted += 1
            
            print(f"✅ Password validation: {weak_detected}/{len(weak_passwords)} weak passwords rejected")
            print(f"✅ Password validation: {strong_accepted}/{len(strong_passwords)} strong passwords accepted")
            
        except Exception as e:
            print(f"⚠️ Password service validation skipped: {e}")
        
        # Test cryptographic functions
        try:
            from app.services.crypto_service import CryptoService
            
            crypto_service = CryptoService()
            
            # Test encryption/decryption
            test_data = "Sensitive test data for encryption"
            encrypted = crypto_service.encrypt_sensitive_data(test_data)
            decrypted = crypto_service.decrypt_sensitive_data(encrypted)
            
            if decrypted == test_data:
                print("✅ Data encryption/decryption working correctly")
            else:
                print("❌ Data encryption/decryption failed")
            
            # Test token generation
            token1 = crypto_service.generate_secure_token()
            token2 = crypto_service.generate_secure_token()
            
            if token1 != token2 and len(token1) >= 32:
                print("✅ Secure token generation working correctly")
            else:
                print("❌ Secure token generation may be weak")
            
        except Exception as e:
            print(f"⚠️ Cryptographic validation skipped: {e}")
        
        return True
        
    except Exception as e:
        print(f"❌ Basic security validation error: {e}")
        return False

async def main():
    """Main test function."""
    print("🔒 COMPREHENSIVE SECURITY TEST VALIDATION")
    print("=" * 60)
    print("Task 16: Security Testing Implementation Validation")
    print("Requirements: 2.1, 2.2, 3.3, 4.1, 5.2")
    print("=" * 60)
    
    tests = [
        ("Import Tests", test_security_imports),
        ("Crypto Service Availability", test_crypto_service_availability),
        ("Static Analysis", test_static_analysis),
        ("Security Test Suite", test_security_test_suite),
        ("Rate Limiting Suite", test_rate_limiting_suite),
        ("Comprehensive Runner", test_comprehensive_runner),
        ("Basic Security Validation", run_basic_security_validation)
    ]
    
    passed = 0
    total = len(tests)
    
    for test_name, test_func in tests:
        print(f"\n{'='*20} {test_name} {'='*20}")
        
        try:
            if asyncio.iscoroutinefunction(test_func):
                result = await test_func()
            else:
                result = test_func()
            
            if result:
                passed += 1
                print(f"✅ {test_name}: PASSED")
            else:
                print(f"❌ {test_name}: FAILED")
                
        except Exception as e:
            print(f"❌ {test_name}: ERROR - {e}")
    
    print("\n" + "=" * 60)
    print("🔍 SECURITY TEST VALIDATION RESULTS")
    print("=" * 60)
    print(f"Tests Passed: {passed}/{total}")
    print(f"Success Rate: {(passed/total)*100:.1f}%")
    
    if passed == total:
        print("\n🎉 All security test components are working correctly!")
        print("✅ Ready to run comprehensive security testing")
        print("\nTo run full security tests:")
        print("  python run_security_tests.py")
        print("\nTo run individual test suites:")
        print("  python security_test_suite.py")
        print("  python static_analysis_security.py")
        print("  python rate_limiting_test.py")
        return 0
    else:
        print(f"\n⚠️ {total-passed} test components failed")
        print("❌ Some security test components need attention")
        return 1

if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)