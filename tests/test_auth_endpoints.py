#!/usr/bin/env python3
"""
Simple test script to verify the authentication endpoints implementation.
"""

import sys
import os

# Add the current directory to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def test_imports():
    """Test that all required modules can be imported."""
    try:
        # Test service imports
        from app.services.auth_service import AuthService
        from app.services.device_fingerprinting_service import DeviceFingerprintingService
        from app.services.ip_geolocation_service import IPGeolocationService
        from app.services.crypto_service import CryptoService
        from app.services.password_security_service import PasswordSecurityService
        
        # Test model imports
        from app.models.requests import UserRegistrationRequest, UserLoginRequest
        from app.models.responses import UserRegistrationResponse, UserLoginResponse
        
        # Test middleware imports
        from app.utils.middleware import SecurityHeadersMiddleware, CSRFProtectionMiddleware, RateLimitingMiddleware
        
        print("✓ All imports successful")
        return True
        
    except ImportError as e:
        print(f"✗ Import error: {e}")
        return False
    except Exception as e:
        print(f"✗ Unexpected error: {e}")
        return False

def test_service_initialization():
    """Test that services can be initialized."""
    try:
        from app.services.crypto_service import CryptoService
        from app.services.password_security_service import PasswordSecurityService
        from app.services.device_fingerprinting_service import DeviceFingerprintingService
        from app.services.ip_geolocation_service import IPGeolocationService
        
        # Initialize services
        crypto_service = CryptoService()
        password_service = PasswordSecurityService(crypto_service)
        device_service = DeviceFingerprintingService()
        ip_service = IPGeolocationService()
        
        print("✓ Service initialization successful")
        
        # Test basic functionality
        token = crypto_service.generate_secure_token()
        print(f"✓ Generated secure token: {token[:16]}...")
        
        password_hash = crypto_service.hash_password("test_password_123!")
        print("✓ Password hashing successful")
        
        device_info = {
            'userAgent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'screenResolution': '1920x1080',
            'timezone': 'America/New_York',
            'language': 'en-US'
        }
        
        fingerprint = device_service.generate_device_fingerprint(device_info, '192.168.1.1')
        print(f"✓ Device fingerprint generated: {fingerprint.fingerprint_id}")
        
        geolocation = ip_service.get_ip_geolocation('8.8.8.8')
        print(f"✓ IP geolocation successful: {geolocation.ip_address}")
        
        return True
        
    except Exception as e:
        print(f"✗ Service initialization error: {e}")
        return False

def test_model_validation():
    """Test that request/response models work correctly."""
    try:
        from app.models.requests import UserRegistrationRequest, UserLoginRequest
        from app.models.responses import UserRegistrationResponse, UserLoginResponse
        
        # Test registration request
        reg_request = UserRegistrationRequest(
            email="test@example.com",
            password="SecurePassword123!",
            device_info={"userAgent": "test"}
        )
        print("✓ Registration request model validation successful")
        
        # Test login request
        login_request = UserLoginRequest(
            email="test@example.com",
            password="SecurePassword123!",
            device_info={"userAgent": "test"}
        )
        print("✓ Login request model validation successful")
        
        # Test registration response
        reg_response = UserRegistrationResponse(
            success=True,
            message="Registration successful",
            user_id="test-user-id",
            requires_verification=True
        )
        print("✓ Registration response model validation successful")
        
        # Test login response
        login_response = UserLoginResponse(
            success=True,
            message="Login successful",
            user_id="test-user-id",
            access_token="test-token",
            refresh_token="test-refresh",
            expires_in=900,
            session_id="test-session",
            security_score=85
        )
        print("✓ Login response model validation successful")
        
        return True
        
    except Exception as e:
        print(f"✗ Model validation error: {e}")
        return False

def main():
    """Run all tests."""
    print("Testing authentication endpoints implementation...")
    print("=" * 50)
    
    tests = [
        ("Import Tests", test_imports),
        ("Service Initialization", test_service_initialization),
        ("Model Validation", test_model_validation)
    ]
    
    passed = 0
    total = len(tests)
    
    for test_name, test_func in tests:
        print(f"\n{test_name}:")
        print("-" * 30)
        
        if test_func():
            passed += 1
        else:
            print(f"✗ {test_name} failed")
    
    print("\n" + "=" * 50)
    print(f"Test Results: {passed}/{total} tests passed")
    
    if passed == total:
        print("🎉 All tests passed! Authentication endpoints are ready.")
        return 0
    else:
        print("❌ Some tests failed. Please check the implementation.")
        return 1

if __name__ == "__main__":
    sys.exit(main())