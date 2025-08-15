#!/usr/bin/env python3
"""
Test script for the ultra-secure password reset functionality.
"""

import asyncio
import sys
import os
from datetime import datetime, timezone

# Add the app directory to the Python path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'app'))

async def test_password_reset_service():
    """Test the password reset service functionality."""
    try:
        print("Testing password reset service imports...")
        
        # Test imports
        from app.services.password_reset_service import PasswordResetService, PasswordResetResult
        from app.services.crypto_service import CryptoService
        from app.services.auth_code_service import AuthCodeService
        from app.services.ip_geolocation_service import IPGeolocationService
        from app.services.device_fingerprinting_service import DeviceFingerprintingService
        from app.services.session_manager import SessionManager
        from app.services.email_service import EmailService
        
        print("✓ All imports successful")
        
        # Test 8-digit code generation
        print("\nTesting 8-digit code generation...")
        
        # Create a mock password reset service
        class MockPasswordResetService(PasswordResetService):
            def __init__(self):
                # Initialize with minimal dependencies for testing
                pass
            
            def test_code_generation(self):
                return self._generate_secure_8_digit_code()
        
        mock_service = MockPasswordResetService()
        
        # Generate multiple codes to test
        codes = []
        for i in range(10):
            code = mock_service.test_code_generation()
            codes.append(code)
            print(f"Generated code {i+1}: {code}")
            
            # Validate code format
            assert len(code) == 8, f"Code length should be 8, got {len(code)}"
            assert code.isdigit(), f"Code should be all digits, got {code}"
        
        # Check uniqueness
        unique_codes = set(codes)
        print(f"Generated {len(codes)} codes, {len(unique_codes)} unique")
        assert len(unique_codes) == len(codes), "All codes should be unique"
        
        print("✓ 8-digit code generation test passed")
        
        # Test progressive delay calculation
        print("\nTesting progressive delay mechanism...")
        
        class MockDelayService(PasswordResetService):
            def __init__(self):
                self.progressive_delays = [1.0, 5.0, 15.0]
                self.code_attempts = {}
            
            def test_progressive_delay(self, code, ip_address, attempt_count):
                # Simulate failed attempts
                import hashlib
                code_hash = hashlib.sha256(code.encode()).hexdigest()
                
                if code_hash not in self.code_attempts:
                    self.code_attempts[code_hash] = []
                
                # Add failed attempts
                from dataclasses import dataclass
                from datetime import datetime, timezone
                
                @dataclass
                class ResetAttempt:
                    ip_address: str
                    email: str
                    timestamp: datetime
                    success: bool
                    failure_reason: str
                    device_fingerprint: str
                    threat_score: int
                    progressive_delay: float
                
                for i in range(attempt_count):
                    self.code_attempts[code_hash].append(ResetAttempt(
                        ip_address=ip_address,
                        email="test",
                        timestamp=datetime.now(timezone.utc),
                        success=False,
                        failure_reason="invalid_code",
                        device_fingerprint=None,
                        threat_score=70,
                        progressive_delay=0.0
                    ))
                
                return self._calculate_progressive_delay_for_code(code, ip_address)
        
        delay_service = MockDelayService()
        
        # Test progressive delays
        test_code = "12345678"
        test_ip = "192.168.1.1"
        
        # First attempt: 1s delay
        delay1 = delay_service.test_progressive_delay(test_code, test_ip, 0)
        print(f"Delay after 0 failed attempts: {delay1}s")
        assert delay1 == 1.0, f"Expected 1.0s delay, got {delay1}s"
        
        # Second attempt: 5s delay
        delay2 = delay_service.test_progressive_delay(test_code + "2", test_ip, 1)
        print(f"Delay after 1 failed attempt: {delay2}s")
        assert delay2 == 5.0, f"Expected 5.0s delay, got {delay2}s"
        
        # Third attempt: 15s delay
        delay3 = delay_service.test_progressive_delay(test_code + "3", test_ip, 2)
        print(f"Delay after 2 failed attempts: {delay3}s")
        assert delay3 == 15.0, f"Expected 15.0s delay, got {delay3}s"
        
        # Fourth attempt: still 15s delay (max)
        delay4 = delay_service.test_progressive_delay(test_code + "4", test_ip, 3)
        print(f"Delay after 3 failed attempts: {delay4}s")
        assert delay4 == 15.0, f"Expected 15.0s delay (max), got {delay4}s"
        
        print("✓ Progressive delay mechanism test passed")
        
        print("\n✅ All password reset service tests passed!")
        return True
        
    except Exception as e:
        print(f"❌ Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    success = asyncio.run(test_password_reset_service())
    sys.exit(0 if success else 1)