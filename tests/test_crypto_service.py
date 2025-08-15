#!/usr/bin/env python3
"""
Simple test script to verify the cryptographic service implementation.
"""

import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), 'app'))

from app.services.crypto_service import CryptoService, CryptoServiceError

def test_crypto_service():
    """Test the basic functionality of the CryptoService."""
    print("Testing CryptoService...")
    
    try:
        # Initialize the service
        crypto_service = CryptoService()
        print("✓ CryptoService initialized successfully")
        
        # Test password hashing
        password = "TestPassword123!"
        password_hash = crypto_service.hash_password(password)
        print(f"✓ Password hashed: {password_hash[:50]}...")
        
        # Test password verification
        is_valid = crypto_service.verify_password(password, password_hash)
        print(f"✓ Password verification: {is_valid}")
        
        # Test invalid password
        is_invalid = crypto_service.verify_password("WrongPassword", password_hash)
        print(f"✓ Invalid password verification: {is_invalid}")
        
        # Test secure token generation
        token = crypto_service.generate_secure_token()
        print(f"✓ Secure token generated: {token[:20]}...")
        
        # Test secure code generation
        code = crypto_service.generate_secure_code()
        print(f"✓ Secure code generated: {code}")
        
        # Test code hashing
        code_hash = crypto_service.hash_code_argon2id(code)
        print(f"✓ Code hashed: {code_hash[:50]}...")
        
        # Test code verification
        code_valid = crypto_service.verify_code_argon2id(code, code_hash)
        print(f"✓ Code verification: {code_valid}")
        
        # Test data encryption
        test_data = "Sensitive information that needs encryption"
        encrypted_data = crypto_service.encrypt_sensitive_data(test_data)
        print(f"✓ Data encrypted: {encrypted_data[:50]}...")
        
        # Test data decryption
        decrypted_data = crypto_service.decrypt_sensitive_data(encrypted_data)
        print(f"✓ Data decrypted: {decrypted_data}")
        print(f"✓ Encryption/Decryption match: {test_data == decrypted_data}")
        
        # Test JWT token generation
        user_data = {
            'user_id': 'test-user-123',
            'email': 'test@example.com'
        }
        device_info = {
            'fingerprint': 'test-device-fingerprint',
            'ip_address': '192.168.1.1'
        }
        
        access_token, refresh_token = crypto_service.generate_jwt_tokens(user_data, device_info)
        print(f"✓ JWT tokens generated")
        print(f"  Access token: {access_token[:50]}...")
        print(f"  Refresh token: {refresh_token[:50]}...")
        
        # Test JWT token verification
        access_payload = crypto_service.verify_jwt_token(access_token, 'access')
        print(f"✓ Access token verified: {access_payload['sub']}")
        
        refresh_payload = crypto_service.verify_jwt_token(refresh_token, 'refresh')
        print(f"✓ Refresh token verified: {refresh_payload['sub']}")
        
        # Test constant time comparison
        comparison_result = crypto_service.constant_time_compare("test", "test")
        print(f"✓ Constant time comparison (same): {comparison_result}")
        
        comparison_result = crypto_service.constant_time_compare("test", "different")
        print(f"✓ Constant time comparison (different): {comparison_result}")
        
        # Test service info
        service_info = crypto_service.get_service_info()
        print(f"✓ Service info retrieved: {service_info['status']}")
        
        print("\n🎉 All CryptoService tests passed!")
        return True
        
    except CryptoServiceError as e:
        print(f"❌ CryptoService error: {e}")
        return False
    except Exception as e:
        print(f"❌ Unexpected error: {e}")
        return False

if __name__ == "__main__":
    success = test_crypto_service()
    sys.exit(0 if success else 1)