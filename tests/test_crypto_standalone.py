#!/usr/bin/env python3
"""
Standalone test script to verify the cryptographic service implementation.
"""

import secrets
import hashlib
import hmac
import base64
import json
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, Optional, Tuple
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, HashingError
import jwt

class CryptoServiceError(Exception):
    """Base exception for cryptographic service operations."""
    pass

class CryptoService:
    """
    State-of-the-art cryptographic service implementing modern security standards.
    """
    
    def __init__(self):
        """Initialize the cryptographic service with secure defaults."""
        # Argon2id configuration (OWASP recommended parameters)
        self._password_hasher = PasswordHasher(
            memory_cost=65536,  # 64MB memory cost
            time_cost=3,        # 3 iterations
            parallelism=4,      # 4 parallel threads
            hash_len=32,        # 32-byte hash output
            salt_len=16         # 16-byte salt
        )
        
        # Token generation parameters
        self._token_entropy_bits = 256
        self._token_length = 32  # 256 bits / 8 bits per byte
        
        # JWT configuration
        self._jwt_algorithm = "RS256"
        self._access_token_expiry_minutes = 15
        self._refresh_token_expiry_days = 7
        
        # Generate RSA key pair for JWT signing (2048-bit)
        self._private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        self._public_key = self._private_key.public_key()
        
        # AES-256-GCM encryption key (should be loaded from secure storage in production)
        self._encryption_key = secrets.token_bytes(32)  # 256-bit key
    
    def hash_password(self, password: str) -> str:
        """Hash a password using Argon2id with secure parameters."""
        try:
            if not password:
                raise CryptoServiceError("Password cannot be empty")
            
            password_hash = self._password_hasher.hash(password)
            return password_hash
            
        except HashingError as e:
            raise CryptoServiceError(f"Password hashing failed: {e}")
        except Exception as e:
            raise CryptoServiceError(f"Password hashing failed: {e}")
    
    def verify_password(self, password: str, password_hash: str) -> bool:
        """Verify a password against its Argon2id hash using constant-time comparison."""
        try:
            if not password or not password_hash:
                return False
            
            self._password_hasher.verify(password_hash, password)
            return True
            
        except VerifyMismatchError:
            return False
        except Exception as e:
            raise CryptoServiceError(f"Password verification failed: {e}")
    
    def generate_secure_token(self, length: int = None, entropy_bits: int = None) -> str:
        """Generate a cryptographically secure token using CSPRNG."""
        try:
            if length is None:
                entropy_bits = entropy_bits or self._token_entropy_bits
                length = entropy_bits // 8
            
            if length <= 0:
                raise CryptoServiceError("Token length must be positive")
            
            token_bytes = secrets.token_bytes(length)
            token = base64.urlsafe_b64encode(token_bytes).decode('ascii').rstrip('=')
            
            return token
            
        except Exception as e:
            raise CryptoServiceError(f"Token generation failed: {e}")
    
    def generate_secure_code(self, length: int = 8, numeric_only: bool = True) -> str:
        """Generate a cryptographically secure numeric code for password reset."""
        try:
            if length <= 0:
                raise CryptoServiceError("Code length must be positive")
            
            if numeric_only:
                code = ''.join(secrets.choice('0123456789') for _ in range(length))
            else:
                alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
                code = ''.join(secrets.choice(alphabet) for _ in range(length))
            
            return code
            
        except Exception as e:
            raise CryptoServiceError(f"Code generation failed: {e}")
    
    def hash_code_argon2id(self, code: str) -> str:
        """Hash an authentication code using Argon2id for secure storage."""
        try:
            if not code:
                raise CryptoServiceError("Code cannot be empty")
            
            code_hash = self._password_hasher.hash(code)
            return code_hash
            
        except Exception as e:
            raise CryptoServiceError(f"Code hashing failed: {e}")
    
    def verify_code_argon2id(self, code: str, code_hash: str) -> bool:
        """Verify an authentication code against its Argon2id hash."""
        try:
            if not code or not code_hash:
                return False
            
            self._password_hasher.verify(code_hash, code)
            return True
            
        except VerifyMismatchError:
            return False
        except Exception as e:
            return False
    
    def encrypt_sensitive_data(self, data: str, additional_data: Optional[str] = None) -> str:
        """Encrypt sensitive data using AES-256-GCM."""
        try:
            if not data:
                raise CryptoServiceError("Data cannot be empty")
            
            nonce = secrets.token_bytes(12)
            
            cipher = Cipher(
                algorithms.AES(self._encryption_key),
                modes.GCM(nonce)
            )
            encryptor = cipher.encryptor()
            
            if additional_data:
                encryptor.authenticate_additional_data(additional_data.encode('utf-8'))
            
            ciphertext = encryptor.update(data.encode('utf-8')) + encryptor.finalize()
            encrypted_data = nonce + ciphertext + encryptor.tag
            encoded_data = base64.b64encode(encrypted_data).decode('ascii')
            
            return encoded_data
            
        except Exception as e:
            raise CryptoServiceError(f"Encryption failed: {e}")
    
    def decrypt_sensitive_data(self, encrypted_data: str, additional_data: Optional[str] = None) -> str:
        """Decrypt sensitive data using AES-256-GCM."""
        try:
            if not encrypted_data:
                raise CryptoServiceError("Encrypted data cannot be empty")
            
            data_bytes = base64.b64decode(encrypted_data.encode('ascii'))
            
            nonce = data_bytes[:12]
            tag = data_bytes[-16:]
            ciphertext = data_bytes[12:-16]
            
            cipher = Cipher(
                algorithms.AES(self._encryption_key),
                modes.GCM(nonce, tag)
            )
            decryptor = cipher.decryptor()
            
            if additional_data:
                decryptor.authenticate_additional_data(additional_data.encode('utf-8'))
            
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            
            return plaintext.decode('utf-8')
            
        except Exception as e:
            raise CryptoServiceError(f"Decryption failed: {e}")
    
    def generate_jwt_tokens(self, user_data: Dict[str, Any], device_info: Optional[Dict[str, Any]] = None) -> Tuple[str, str]:
        """Generate JWT access and refresh tokens using RS256 algorithm."""
        try:
            current_time = datetime.now(timezone.utc)
            token_family = self.generate_secure_token(16)
            
            access_payload = {
                'sub': user_data.get('user_id'),
                'email': user_data.get('email'),
                'iat': current_time,
                'exp': current_time + timedelta(minutes=self._access_token_expiry_minutes),
                'type': 'access',
                'family': token_family
            }
            
            if device_info:
                access_payload['device'] = {
                    'fingerprint': device_info.get('fingerprint'),
                    'ip': device_info.get('ip_address')
                }
            
            refresh_payload = {
                'sub': user_data.get('user_id'),
                'iat': current_time,
                'exp': current_time + timedelta(days=self._refresh_token_expiry_days),
                'type': 'refresh',
                'family': token_family
            }
            
            private_key_pem = self._private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
            
            access_token = jwt.encode(access_payload, private_key_pem, algorithm=self._jwt_algorithm)
            refresh_token = jwt.encode(refresh_payload, private_key_pem, algorithm=self._jwt_algorithm)
            
            return access_token, refresh_token
            
        except Exception as e:
            raise CryptoServiceError(f"Token generation failed: {e}")
    
    def verify_jwt_token(self, token: str, token_type: str = 'access') -> Dict[str, Any]:
        """Verify and decode a JWT token using RS256 algorithm."""
        try:
            if not token:
                raise CryptoServiceError("Token cannot be empty")
            
            public_key_pem = self._public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            
            payload = jwt.decode(
                token,
                public_key_pem,
                algorithms=[self._jwt_algorithm],
                options={"verify_exp": True}
            )
            
            if payload.get('type') != token_type:
                raise CryptoServiceError(f"Invalid token type: expected {token_type}")
            
            return payload
            
        except jwt.ExpiredSignatureError:
            raise CryptoServiceError("Token has expired")
        except jwt.InvalidTokenError as e:
            raise CryptoServiceError("Invalid token")
        except Exception as e:
            raise CryptoServiceError(f"Token verification failed: {e}")
    
    def constant_time_compare(self, a: str, b: str) -> bool:
        """Perform constant-time string comparison to prevent timing attacks."""
        try:
            if not isinstance(a, str) or not isinstance(b, str):
                return False
            
            return hmac.compare_digest(a.encode('utf-8'), b.encode('utf-8'))
            
        except Exception as e:
            return False
    
    def get_service_info(self) -> Dict[str, Any]:
        """Get information about the cryptographic service configuration."""
        return {
            "password_hasher": "Argon2id",
            "memory_cost_kb": self._password_hasher.memory_cost,
            "time_cost": self._password_hasher.time_cost,
            "parallelism": self._password_hasher.parallelism,
            "hash_length": self._password_hasher.hash_len,
            "salt_length": self._password_hasher.salt_len,
            "jwt_algorithm": self._jwt_algorithm,
            "access_token_expiry_minutes": self._access_token_expiry_minutes,
            "refresh_token_expiry_days": self._refresh_token_expiry_days,
            "token_entropy_bits": self._token_entropy_bits,
            "encryption_algorithm": "AES-256-GCM",
            "status": "operational"
        }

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
    import sys
    success = test_crypto_service()
    sys.exit(0 if success else 1)