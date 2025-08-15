"""
Cryptographic service providing state-of-the-art security operations.

This module implements military-grade cryptographic operations including:
- Argon2id password hashing with configurable parameters
- Cryptographically secure token generation using CSPRNG
- AES-256-GCM field-level encryption
- RS256 JWT token generation and validation
- Constant-time comparison operations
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
import logging

logger = logging.getLogger(__name__)


class CryptoServiceError(Exception):
    """Base exception for cryptographic service operations."""
    pass


class CryptoService:
    """
    State-of-the-art cryptographic service implementing modern security standards.
    
    Features:
    - Argon2id password hashing with memory cost 64MB, time cost 3, parallelism 4
    - CSPRNG token generation with 256-bit entropy
    - AES-256-GCM field-level encryption
    - RS256 JWT tokens with 2048-bit RSA keys
    - Constant-time comparison for security-sensitive operations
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
        
        logger.info("CryptoService initialized with Argon2id and RS256 JWT")
    
    def hash_password(self, password: str, custom_salt: Optional[bytes] = None) -> str:
        """
        Hash a password using Argon2id with secure parameters.
        
        Args:
            password: Plain text password to hash
            custom_salt: Optional custom salt (for testing purposes)
            
        Returns:
            Argon2id hash string including salt and parameters
            
        Raises:
            CryptoServiceError: If password hashing fails
        """
        try:
            if not password:
                raise CryptoServiceError("Password cannot be empty")
            
            # Use Argon2id with OWASP recommended parameters
            password_hash = self._password_hasher.hash(password)
            
            logger.debug("Password hashed successfully with Argon2id")
            return password_hash
            
        except HashingError as e:
            logger.error(f"Argon2id hashing failed: {e}")
            raise CryptoServiceError(f"Password hashing failed: {e}")
        except Exception as e:
            logger.error(f"Unexpected error during password hashing: {e}")
            raise CryptoServiceError(f"Password hashing failed: {e}")
    
    def verify_password(self, password: str, password_hash: str) -> bool:
        """
        Verify a password against its Argon2id hash using constant-time comparison.
        
        Args:
            password: Plain text password to verify
            password_hash: Argon2id hash to verify against
            
        Returns:
            True if password matches hash, False otherwise
            
        Raises:
            CryptoServiceError: If password verification fails
        """
        try:
            if not password or not password_hash:
                return False
            
            # Use Argon2id's built-in constant-time verification
            self._password_hasher.verify(password_hash, password)
            
            logger.debug("Password verification successful")
            return True
            
        except VerifyMismatchError:
            logger.debug("Password verification failed - mismatch")
            return False
        except Exception as e:
            logger.error(f"Unexpected error during password verification: {e}")
            raise CryptoServiceError(f"Password verification failed: {e}")
    
    def generate_secure_token(self, length: int = None, entropy_bits: int = None) -> str:
        """
        Generate a cryptographically secure token using CSPRNG.
        
        Args:
            length: Token length in bytes (default: 32 for 256-bit entropy)
            entropy_bits: Desired entropy in bits (default: 256)
            
        Returns:
            Base64-encoded secure token
            
        Raises:
            CryptoServiceError: If token generation fails
        """
        try:
            # Use provided length or calculate from entropy bits
            if length is None:
                entropy_bits = entropy_bits or self._token_entropy_bits
                length = entropy_bits // 8
            
            if length <= 0:
                raise CryptoServiceError("Token length must be positive")
            
            # Generate cryptographically secure random bytes
            token_bytes = secrets.token_bytes(length)
            
            # Encode as URL-safe base64
            token = base64.urlsafe_b64encode(token_bytes).decode('ascii').rstrip('=')
            
            logger.debug(f"Generated secure token with {length * 8} bits of entropy")
            return token
            
        except Exception as e:
            logger.error(f"Secure token generation failed: {e}")
            raise CryptoServiceError(f"Token generation failed: {e}")
    
    def generate_secure_code(self, length: int = 8, numeric_only: bool = True) -> str:
        """
        Generate a cryptographically secure numeric code for password reset.
        
        Args:
            length: Code length in characters (default: 8)
            numeric_only: If True, generate numeric-only code (default: True)
            
        Returns:
            Secure numeric code
            
        Raises:
            CryptoServiceError: If code generation fails
        """
        try:
            if length <= 0:
                raise CryptoServiceError("Code length must be positive")
            
            if numeric_only:
                # Generate secure numeric code
                code = ''.join(secrets.choice('0123456789') for _ in range(length))
            else:
                # Generate alphanumeric code
                alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
                code = ''.join(secrets.choice(alphabet) for _ in range(length))
            
            logger.debug(f"Generated secure {'numeric' if numeric_only else 'alphanumeric'} code")
            return code
            
        except Exception as e:
            logger.error(f"Secure code generation failed: {e}")
            raise CryptoServiceError(f"Code generation failed: {e}")
    
    def hash_code_argon2id(self, code: str) -> str:
        """
        Hash an authentication code using Argon2id for secure storage.
        
        Args:
            code: Plain text code to hash
            
        Returns:
            Argon2id hash of the code
            
        Raises:
            CryptoServiceError: If code hashing fails
        """
        try:
            if not code:
                raise CryptoServiceError("Code cannot be empty")
            
            # Use the same Argon2id hasher for consistency
            code_hash = self._password_hasher.hash(code)
            
            logger.debug("Authentication code hashed successfully with Argon2id")
            return code_hash
            
        except Exception as e:
            logger.error(f"Code hashing failed: {e}")
            raise CryptoServiceError(f"Code hashing failed: {e}")
    
    def verify_code_argon2id(self, code: str, code_hash: str) -> bool:
        """
        Verify an authentication code against its Argon2id hash.
        
        Args:
            code: Plain text code to verify
            code_hash: Argon2id hash to verify against
            
        Returns:
            True if code matches hash, False otherwise
        """
        try:
            if not code or not code_hash:
                return False
            
            # Use constant-time verification
            self._password_hasher.verify(code_hash, code)
            return True
            
        except VerifyMismatchError:
            return False
        except Exception as e:
            logger.error(f"Code verification failed: {e}")
            return False
    
    def encrypt_sensitive_data(self, data: str, additional_data: Optional[str] = None) -> str:
        """
        Encrypt sensitive data using AES-256-GCM.
        
        Args:
            data: Plain text data to encrypt
            additional_data: Optional additional authenticated data
            
        Returns:
            Base64-encoded encrypted data with nonce and tag
            
        Raises:
            CryptoServiceError: If encryption fails
        """
        try:
            if not data:
                raise CryptoServiceError("Data cannot be empty")
            
            # Generate random nonce (96 bits for GCM)
            nonce = secrets.token_bytes(12)
            
            # Create AES-256-GCM cipher
            cipher = Cipher(
                algorithms.AES(self._encryption_key),
                modes.GCM(nonce)
            )
            encryptor = cipher.encryptor()
            
            # Add additional authenticated data if provided
            if additional_data:
                encryptor.authenticate_additional_data(additional_data.encode('utf-8'))
            
            # Encrypt the data
            ciphertext = encryptor.update(data.encode('utf-8')) + encryptor.finalize()
            
            # Combine nonce, ciphertext, and authentication tag
            encrypted_data = nonce + ciphertext + encryptor.tag
            
            # Encode as base64
            encoded_data = base64.b64encode(encrypted_data).decode('ascii')
            
            logger.debug("Data encrypted successfully with AES-256-GCM")
            return encoded_data
            
        except Exception as e:
            logger.error(f"Data encryption failed: {e}")
            raise CryptoServiceError(f"Encryption failed: {e}")
    
    def decrypt_sensitive_data(self, encrypted_data: str, additional_data: Optional[str] = None) -> str:
        """
        Decrypt sensitive data using AES-256-GCM.
        
        Args:
            encrypted_data: Base64-encoded encrypted data
            additional_data: Optional additional authenticated data
            
        Returns:
            Decrypted plain text data
            
        Raises:
            CryptoServiceError: If decryption fails
        """
        try:
            if not encrypted_data:
                raise CryptoServiceError("Encrypted data cannot be empty")
            
            # Decode from base64
            data_bytes = base64.b64decode(encrypted_data.encode('ascii'))
            
            # Extract nonce (12 bytes), ciphertext, and tag (16 bytes)
            nonce = data_bytes[:12]
            tag = data_bytes[-16:]
            ciphertext = data_bytes[12:-16]
            
            # Create AES-256-GCM cipher
            cipher = Cipher(
                algorithms.AES(self._encryption_key),
                modes.GCM(nonce, tag)
            )
            decryptor = cipher.decryptor()
            
            # Add additional authenticated data if provided
            if additional_data:
                decryptor.authenticate_additional_data(additional_data.encode('utf-8'))
            
            # Decrypt the data
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            
            logger.debug("Data decrypted successfully with AES-256-GCM")
            return plaintext.decode('utf-8')
            
        except Exception as e:
            logger.error(f"Data decryption failed: {e}")
            raise CryptoServiceError(f"Decryption failed: {e}")
    
    def generate_jwt_tokens(self, user_data: Dict[str, Any], device_info: Optional[Dict[str, Any]] = None) -> Tuple[str, str]:
        """
        Generate JWT access and refresh tokens using RS256 algorithm.
        
        Args:
            user_data: User information to include in token
            device_info: Optional device information for security
            
        Returns:
            Tuple of (access_token, refresh_token)
            
        Raises:
            CryptoServiceError: If token generation fails
        """
        try:
            current_time = datetime.now(timezone.utc)
            
            # Use provided token family or generate unique token family ID for refresh token rotation
            token_family = user_data.get('token_family') or self.generate_secure_token(16)
            
            # Access token payload
            access_payload = {
                'sub': user_data.get('user_id'),
                'email': user_data.get('email'),
                'iat': current_time,
                'exp': current_time + timedelta(minutes=self._access_token_expiry_minutes),
                'type': 'access',
                'family': token_family
            }
            
            # Add device info if provided
            if device_info:
                access_payload['device'] = {
                    'fingerprint': device_info.get('fingerprint'),
                    'ip': device_info.get('ip_address')
                }
            
            # Refresh token payload
            refresh_payload = {
                'sub': user_data.get('user_id'),
                'iat': current_time,
                'exp': current_time + timedelta(days=self._refresh_token_expiry_days),
                'type': 'refresh',
                'family': token_family
            }
            
            # Serialize private key for JWT
            private_key_pem = self._private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
            
            # Generate tokens
            access_token = jwt.encode(access_payload, private_key_pem, algorithm=self._jwt_algorithm)
            refresh_token = jwt.encode(refresh_payload, private_key_pem, algorithm=self._jwt_algorithm)
            
            logger.debug(f"Generated JWT tokens for user {user_data.get('user_id')}")
            return access_token, refresh_token
            
        except Exception as e:
            logger.error(f"JWT token generation failed: {e}")
            raise CryptoServiceError(f"Token generation failed: {e}")
    
    def verify_jwt_token(self, token: str, token_type: str = 'access') -> Dict[str, Any]:
        """
        Verify and decode a JWT token using RS256 algorithm.
        
        Args:
            token: JWT token to verify
            token_type: Expected token type ('access' or 'refresh')
            
        Returns:
            Decoded token payload
            
        Raises:
            CryptoServiceError: If token verification fails
        """
        try:
            if not token:
                raise CryptoServiceError("Token cannot be empty")
            
            # Serialize public key for JWT
            public_key_pem = self._public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            
            # Decode and verify token
            payload = jwt.decode(
                token,
                public_key_pem,
                algorithms=[self._jwt_algorithm],
                options={"verify_exp": True}
            )
            
            # Verify token type
            if payload.get('type') != token_type:
                raise CryptoServiceError(f"Invalid token type: expected {token_type}")
            
            logger.debug(f"JWT token verified successfully for user {payload.get('sub')}")
            return payload
            
        except jwt.ExpiredSignatureError:
            logger.debug("JWT token has expired")
            raise CryptoServiceError("Token has expired")
        except jwt.InvalidTokenError as e:
            logger.debug(f"JWT token is invalid: {e}")
            raise CryptoServiceError("Invalid token")
        except Exception as e:
            logger.error(f"JWT token verification failed: {e}")
            raise CryptoServiceError(f"Token verification failed: {e}")
    
    def constant_time_compare(self, a: str, b: str) -> bool:
        """
        Perform constant-time string comparison to prevent timing attacks.
        
        Args:
            a: First string to compare
            b: Second string to compare
            
        Returns:
            True if strings are equal, False otherwise
        """
        try:
            if not isinstance(a, str) or not isinstance(b, str):
                return False
            
            # Use HMAC for constant-time comparison
            return hmac.compare_digest(a.encode('utf-8'), b.encode('utf-8'))
            
        except Exception as e:
            logger.error(f"Constant-time comparison failed: {e}")
            return False
    
    def get_public_key_pem(self) -> str:
        """
        Get the public key in PEM format for external verification.
        
        Returns:
            Public key in PEM format
        """
        try:
            public_key_pem = self._public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            return public_key_pem.decode('utf-8')
            
        except Exception as e:
            logger.error(f"Failed to serialize public key: {e}")
            raise CryptoServiceError(f"Public key serialization failed: {e}")
    
    def get_service_info(self) -> Dict[str, Any]:
        """
        Get information about the cryptographic service configuration.
        
        Returns:
            Dictionary with service configuration (no sensitive data)
        """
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