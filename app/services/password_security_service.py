"""
Advanced password security and validation service.

This module implements state-of-the-art password security features including:
- Password policy engine with zxcvbn strength validation
- Password history tracking with encrypted storage
- Breach database checking for compromised passwords
- Constant-time password verification to prevent timing attacks
"""

import hashlib
import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass
import requests
import zxcvbn
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from .crypto_service import CryptoService, CryptoServiceError

logger = logging.getLogger(__name__)


@dataclass
class PasswordStrengthResult:
    """Result of password strength analysis."""
    score: int  # 0-4 (0=weak, 4=strong)
    feedback: Dict[str, Any]
    crack_times: Dict[str, Any]
    is_acceptable: bool
    warnings: List[str]
    suggestions: List[str]


@dataclass
class PasswordPolicyResult:
    """Result of password policy validation."""
    is_valid: bool
    violations: List[str]
    strength_result: Optional[PasswordStrengthResult]
    is_breached: bool
    breach_count: Optional[int]


class PasswordSecurityError(Exception):
    """Base exception for password security operations."""
    pass


class PasswordSecurityService:
    """
    Advanced password security service implementing modern security standards.
    
    Features:
    - zxcvbn-based password strength validation
    - Configurable password policy engine
    - Password history tracking with encryption
    - Breach database checking (HaveIBeenPwned API)
    - Constant-time operations for security
    """
    
    def __init__(self, crypto_service: CryptoService):
        """
        Initialize the password security service.
        
        Args:
            crypto_service: Cryptographic service instance
        """
        self.crypto_service = crypto_service
        
        # Password policy configuration (OWASP recommended)
        self.password_policy = {
            "min_length": 12,
            "max_length": 128,
            "require_uppercase": True,
            "require_lowercase": True,
            "require_numbers": True,
            "require_symbols": True,
            "min_strength_score": 3,  # zxcvbn score 0-4
            "max_age_days": 90,
            "history_count": 12,  # Remember last 12 passwords
            "check_breaches": True,
            "max_breach_count": 0  # Don't allow any known breaches
        }
        
        # Breach database configuration
        self.breach_api_config = {
            "base_url": "https://api.pwnedpasswords.com/range/",
            "timeout": 5,
            "user_agent": "GoalkeeperAuth/1.0"
        }
        
        logger.info("PasswordSecurityService initialized with zxcvbn and breach checking")
    
    def validate_password_strength(self, password: str, user_inputs: Optional[List[str]] = None) -> PasswordStrengthResult:
        """
        Validate password strength using zxcvbn algorithm.
        
        Args:
            password: Password to validate
            user_inputs: Optional list of user-specific inputs (email, name, etc.)
            
        Returns:
            PasswordStrengthResult with detailed analysis
            
        Raises:
            PasswordSecurityError: If validation fails
        """
        try:
            if not password:
                raise PasswordSecurityError("Password cannot be empty")
            
            # Use zxcvbn for advanced password strength analysis
            user_inputs = user_inputs or []
            result = zxcvbn.zxcvbn(password, user_inputs)
            
            # Extract feedback
            feedback = result.get('feedback', {})
            warnings = feedback.get('warning', []) if isinstance(feedback.get('warning'), list) else [feedback.get('warning', '')]
            suggestions = feedback.get('suggestions', [])
            
            # Filter out empty warnings/suggestions
            warnings = [w for w in warnings if w]
            suggestions = [s for s in suggestions if s]
            
            # Determine if password meets minimum strength requirements
            score = result.get('score', 0)
            is_acceptable = score >= self.password_policy['min_strength_score']
            
            strength_result = PasswordStrengthResult(
                score=score,
                feedback=feedback,
                crack_times=result.get('crack_times_display', {}),
                is_acceptable=is_acceptable,
                warnings=warnings,
                suggestions=suggestions
            )
            
            logger.debug(f"Password strength analysis completed: score={score}, acceptable={is_acceptable}")
            return strength_result
            
        except Exception as e:
            logger.error(f"Password strength validation failed: {e}")
            raise PasswordSecurityError(f"Strength validation failed: {e}")
    
    def check_password_breach(self, password: str) -> Tuple[bool, Optional[int]]:
        """
        Check if password has been compromised in known data breaches.
        
        Uses the HaveIBeenPwned Passwords API with k-anonymity model.
        Only the first 5 characters of the SHA-1 hash are sent to the API.
        
        Args:
            password: Password to check
            
        Returns:
            Tuple of (is_breached, breach_count)
            
        Raises:
            PasswordSecurityError: If breach check fails
        """
        try:
            if not password:
                return False, None
            
            if not self.password_policy['check_breaches']:
                logger.debug("Breach checking disabled in policy")
                return False, None
            
            # Generate SHA-1 hash of password
            password_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
            
            # Use k-anonymity: send only first 5 characters
            hash_prefix = password_hash[:5]
            hash_suffix = password_hash[5:]
            
            # Query HaveIBeenPwned API
            url = f"{self.breach_api_config['base_url']}{hash_prefix}"
            headers = {
                'User-Agent': self.breach_api_config['user_agent']
            }
            
            response = requests.get(
                url,
                headers=headers,
                timeout=self.breach_api_config['timeout']
            )
            
            if response.status_code == 200:
                # Parse response to find matching hash suffix
                for line in response.text.splitlines():
                    if ':' in line:
                        suffix, count = line.split(':', 1)
                        if suffix == hash_suffix:
                            breach_count = int(count)
                            is_breached = breach_count > self.password_policy['max_breach_count']
                            logger.debug(f"Password found in {breach_count} breaches")
                            return is_breached, breach_count
                
                # Hash not found in breaches
                logger.debug("Password not found in known breaches")
                return False, 0
                
            elif response.status_code == 404:
                # No breaches found for this hash prefix
                logger.debug("No breaches found for password hash prefix")
                return False, 0
            else:
                logger.warning(f"Breach API returned status {response.status_code}")
                # Fail open - don't block user if API is down
                return False, None
                
        except requests.RequestException as e:
            logger.warning(f"Breach check API request failed: {e}")
            # Fail open - don't block user if API is unavailable
            return False, None
        except Exception as e:
            logger.error(f"Password breach check failed: {e}")
            raise PasswordSecurityError(f"Breach check failed: {e}")
    
    def validate_password_policy(self, password: str, user_inputs: Optional[List[str]] = None) -> PasswordPolicyResult:
        """
        Validate password against comprehensive security policy.
        
        Args:
            password: Password to validate
            user_inputs: Optional user-specific inputs for strength analysis
            
        Returns:
            PasswordPolicyResult with detailed validation results
            
        Raises:
            PasswordSecurityError: If validation fails
        """
        try:
            violations = []
            
            # Basic length requirements
            if len(password) < self.password_policy['min_length']:
                violations.append(f"Password must be at least {self.password_policy['min_length']} characters long")
            
            if len(password) > self.password_policy['max_length']:
                violations.append(f"Password must be no more than {self.password_policy['max_length']} characters long")
            
            # Character class requirements
            if self.password_policy['require_uppercase'] and not any(c.isupper() for c in password):
                violations.append("Password must contain at least one uppercase letter")
            
            if self.password_policy['require_lowercase'] and not any(c.islower() for c in password):
                violations.append("Password must contain at least one lowercase letter")
            
            if self.password_policy['require_numbers'] and not any(c.isdigit() for c in password):
                violations.append("Password must contain at least one number")
            
            if self.password_policy['require_symbols']:
                symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?"
                if not any(c in symbols for c in password):
                    violations.append("Password must contain at least one special character")
            
            # Strength analysis using zxcvbn
            strength_result = self.validate_password_strength(password, user_inputs)
            
            if not strength_result.is_acceptable:
                violations.append(f"Password strength score ({strength_result.score}) is below minimum required ({self.password_policy['min_strength_score']})")
            
            # Breach checking
            is_breached, breach_count = self.check_password_breach(password)
            
            if is_breached and breach_count is not None:
                violations.append(f"Password has been found in {breach_count} known data breaches")
            
            # Determine overall validity
            is_valid = len(violations) == 0 and not is_breached
            
            policy_result = PasswordPolicyResult(
                is_valid=is_valid,
                violations=violations,
                strength_result=strength_result,
                is_breached=is_breached,
                breach_count=breach_count
            )
            
            logger.debug(f"Password policy validation completed: valid={is_valid}, violations={len(violations)}")
            return policy_result
            
        except Exception as e:
            logger.error(f"Password policy validation failed: {e}")
            raise PasswordSecurityError(f"Policy validation failed: {e}")
    
    def hash_password_with_history(self, password: str) -> Tuple[str, str]:
        """
        Hash password using Argon2id and prepare for history storage.
        
        Args:
            password: Plain text password to hash
            
        Returns:
            Tuple of (password_hash, history_entry)
            
        Raises:
            PasswordSecurityError: If hashing fails
        """
        try:
            # Hash password using crypto service
            password_hash = self.crypto_service.hash_password(password)
            
            # Create history entry with timestamp
            history_entry = {
                "hash": password_hash,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "algorithm": "argon2id"
            }
            
            # Encrypt history entry for storage
            encrypted_history = self.crypto_service.encrypt_sensitive_data(
                json.dumps(history_entry)
            )
            
            logger.debug("Password hashed and prepared for history storage")
            return password_hash, encrypted_history
            
        except Exception as e:
            logger.error(f"Password hashing with history failed: {e}")
            raise PasswordSecurityError(f"Password hashing failed: {e}")
    
    def check_password_history(self, password: str, encrypted_history: List[str]) -> bool:
        """
        Check if password has been used before (password history).
        
        Args:
            password: Plain text password to check
            encrypted_history: List of encrypted password history entries
            
        Returns:
            True if password was used before, False otherwise
            
        Raises:
            PasswordSecurityError: If history check fails
        """
        try:
            if not encrypted_history:
                return False
            
            for encrypted_entry in encrypted_history:
                try:
                    # Decrypt history entry
                    decrypted_data = self.crypto_service.decrypt_sensitive_data(encrypted_entry)
                    history_entry = json.loads(decrypted_data)
                    
                    # Verify password against historical hash
                    historical_hash = history_entry.get('hash')
                    if historical_hash and self.crypto_service.verify_password(password, historical_hash):
                        logger.debug("Password found in history")
                        return True
                        
                except Exception as e:
                    logger.warning(f"Failed to check history entry: {e}")
                    continue
            
            logger.debug("Password not found in history")
            return False
            
        except Exception as e:
            logger.error(f"Password history check failed: {e}")
            raise PasswordSecurityError(f"History check failed: {e}")
    
    def validate_new_password(self, password: str, user_inputs: Optional[List[str]] = None, 
                            encrypted_history: Optional[List[str]] = None) -> PasswordPolicyResult:
        """
        Comprehensive validation for new password including history check.
        
        Args:
            password: New password to validate
            user_inputs: Optional user-specific inputs for strength analysis
            encrypted_history: Optional encrypted password history
            
        Returns:
            PasswordPolicyResult with comprehensive validation results
            
        Raises:
            PasswordSecurityError: If validation fails
        """
        try:
            # Perform standard policy validation
            policy_result = self.validate_password_policy(password, user_inputs)
            
            # Check password history if provided
            if encrypted_history:
                is_reused = self.check_password_history(password, encrypted_history)
                if is_reused:
                    policy_result.violations.append("Password has been used recently and cannot be reused")
                    policy_result.is_valid = False
            
            logger.debug(f"New password validation completed: valid={policy_result.is_valid}")
            return policy_result
            
        except Exception as e:
            logger.error(f"New password validation failed: {e}")
            raise PasswordSecurityError(f"New password validation failed: {e}")
    
    def verify_password_constant_time(self, password: str, password_hash: str) -> bool:
        """
        Verify password using constant-time comparison to prevent timing attacks.
        
        Args:
            password: Plain text password to verify
            password_hash: Argon2id hash to verify against
            
        Returns:
            True if password matches hash, False otherwise
        """
        try:
            # Use crypto service's constant-time verification
            return self.crypto_service.verify_password(password, password_hash)
            
        except Exception as e:
            logger.error(f"Constant-time password verification failed: {e}")
            return False
    
    def update_password_policy(self, new_policy: Dict[str, Any]) -> None:
        """
        Update password policy configuration.
        
        Args:
            new_policy: New policy configuration
            
        Raises:
            PasswordSecurityError: If policy update fails
        """
        try:
            # Validate policy configuration
            required_keys = [
                'min_length', 'max_length', 'min_strength_score',
                'require_uppercase', 'require_lowercase', 
                'require_numbers', 'require_symbols'
            ]
            
            for key in required_keys:
                if key not in new_policy:
                    raise PasswordSecurityError(f"Missing required policy key: {key}")
            
            # Validate policy values
            if new_policy['min_length'] < 8:
                raise PasswordSecurityError("Minimum length cannot be less than 8")
            
            if new_policy['max_length'] > 256:
                raise PasswordSecurityError("Maximum length cannot exceed 256")
            
            if not 0 <= new_policy['min_strength_score'] <= 4:
                raise PasswordSecurityError("Minimum strength score must be between 0 and 4")
            
            # Update policy
            self.password_policy.update(new_policy)
            
            logger.info("Password policy updated successfully")
            
        except Exception as e:
            logger.error(f"Password policy update failed: {e}")
            raise PasswordSecurityError(f"Policy update failed: {e}")
    
    def get_password_policy(self) -> Dict[str, Any]:
        """
        Get current password policy configuration.
        
        Returns:
            Current password policy configuration
        """
        return self.password_policy.copy()
    
    def get_service_info(self) -> Dict[str, Any]:
        """
        Get information about the password security service.
        
        Returns:
            Dictionary with service configuration (no sensitive data)
        """
        return {
            "password_policy": self.password_policy,
            "breach_checking_enabled": self.password_policy['check_breaches'],
            "strength_analyzer": "zxcvbn",
            "hash_algorithm": "argon2id",
            "history_encryption": "AES-256-GCM",
            "constant_time_verification": True,
            "status": "operational"
        }