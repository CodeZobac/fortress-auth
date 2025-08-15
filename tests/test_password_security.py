#!/usr/bin/env python3
"""
Test script for the password security service.

This script tests all the functionality implemented in task 2:
- Password policy engine with zxcvbn strength validation
- Argon2id hashing with configurable parameters
- Password history tracking with encrypted storage
- Breach database checking for compromised passwords
- Constant-time password verification
"""

import asyncio
import sys
import os
from pathlib import Path

# Add the app directory to the Python path
sys.path.insert(0, str(Path(__file__).parent / "app"))

from app.services.crypto_service import CryptoService
from app.services.password_security_service import PasswordSecurityService


def test_password_strength_validation():
    """Test password strength validation using zxcvbn."""
    print("Testing password strength validation...")
    
    crypto_service = CryptoService()
    password_service = PasswordSecurityService(crypto_service)
    
    # Test weak passwords
    weak_passwords = [
        "password",
        "123456",
        "qwerty",
        "admin",
        "password123"
    ]
    
    for password in weak_passwords:
        result = password_service.validate_password_strength(password)
        print(f"Password '{password}': Score={result.score}, Acceptable={result.is_acceptable}")
        if result.warnings:
            print(f"  Warnings: {result.warnings}")
        if result.suggestions:
            print(f"  Suggestions: {result.suggestions}")
    
    # Test strong passwords
    strong_passwords = [
        "MyStr0ng!P@ssw0rd2024",
        "Correct-Horse-Battery-Staple-99!",
        "Th1s!sAV3ryStr0ngP@ssw0rd#2024"
    ]
    
    for password in strong_passwords:
        result = password_service.validate_password_strength(password)
        print(f"Password '{password}': Score={result.score}, Acceptable={result.is_acceptable}")
    
    print("✓ Password strength validation test completed\n")


def test_password_policy_validation():
    """Test comprehensive password policy validation."""
    print("Testing password policy validation...")
    
    crypto_service = CryptoService()
    password_service = PasswordSecurityService(crypto_service)
    
    # Test passwords that violate various policy rules
    test_cases = [
        ("short", "Too short"),
        ("nouppercase123!", "No uppercase"),
        ("NOLOWERCASE123!", "No lowercase"),
        ("NoNumbers!", "No numbers"),
        ("NoSymbols123", "No symbols"),
        ("MyStr0ng!P@ssw0rd2024", "Should pass all checks")
    ]
    
    for password, description in test_cases:
        result = password_service.validate_password_policy(password)
        print(f"Password '{password}' ({description}):")
        print(f"  Valid: {result.is_valid}")
        if result.violations:
            print(f"  Violations: {result.violations}")
        if result.strength_result:
            print(f"  Strength Score: {result.strength_result.score}")
        print(f"  Breached: {result.is_breached}")
        print()
    
    print("✓ Password policy validation test completed\n")


def test_argon2id_hashing():
    """Test Argon2id password hashing with configurable parameters."""
    print("Testing Argon2id password hashing...")
    
    crypto_service = CryptoService()
    password_service = PasswordSecurityService(crypto_service)
    
    test_password = "MyTestPassword123!"
    
    # Test password hashing
    password_hash, encrypted_history = password_service.hash_password_with_history(test_password)
    print(f"Password hash: {password_hash[:50]}...")
    print(f"Encrypted history entry: {encrypted_history[:50]}...")
    
    # Test password verification
    is_valid = password_service.verify_password_constant_time(test_password, password_hash)
    print(f"Password verification: {is_valid}")
    
    # Test wrong password
    is_invalid = password_service.verify_password_constant_time("WrongPassword", password_hash)
    print(f"Wrong password verification: {is_invalid}")
    
    # Test crypto service info
    crypto_info = crypto_service.get_service_info()
    print(f"Argon2id configuration:")
    print(f"  Memory cost: {crypto_info['memory_cost_kb']} KB")
    print(f"  Time cost: {crypto_info['time_cost']}")
    print(f"  Parallelism: {crypto_info['parallelism']}")
    print(f"  Hash length: {crypto_info['hash_length']}")
    print(f"  Salt length: {crypto_info['salt_length']}")
    
    print("✓ Argon2id hashing test completed\n")


def test_password_history():
    """Test password history tracking with encrypted storage."""
    print("Testing password history tracking...")
    
    crypto_service = CryptoService()
    password_service = PasswordSecurityService(crypto_service)
    
    # Create a history of passwords
    passwords = [
        "OldPassword1!",
        "OldPassword2!",
        "OldPassword3!"
    ]
    
    encrypted_history = []
    
    for password in passwords:
        _, encrypted_entry = password_service.hash_password_with_history(password)
        encrypted_history.append(encrypted_entry)
        print(f"Added password to history: {password}")
    
    # Test checking against history
    for password in passwords:
        is_reused = password_service.check_password_history(password, encrypted_history)
        print(f"Password '{password}' found in history: {is_reused}")
    
    # Test new password not in history
    new_password = "NewPassword123!"
    is_reused = password_service.check_password_history(new_password, encrypted_history)
    print(f"New password '{new_password}' found in history: {is_reused}")
    
    print("✓ Password history test completed\n")


def test_breach_checking():
    """Test breach database checking (if network is available)."""
    print("Testing breach database checking...")
    
    crypto_service = CryptoService()
    password_service = PasswordSecurityService(crypto_service)
    
    # Test known breached passwords
    breached_passwords = [
        "password",
        "123456",
        "password123"
    ]
    
    for password in breached_passwords:
        try:
            is_breached, breach_count = password_service.check_password_breach(password)
            print(f"Password '{password}': Breached={is_breached}, Count={breach_count}")
        except Exception as e:
            print(f"Breach check failed for '{password}': {e}")
    
    # Test a strong password (likely not breached)
    strong_password = "MyVeryUniquePassword2024!@#$%"
    try:
        is_breached, breach_count = password_service.check_password_breach(strong_password)
        print(f"Strong password: Breached={is_breached}, Count={breach_count}")
    except Exception as e:
        print(f"Breach check failed for strong password: {e}")
    
    print("✓ Breach checking test completed\n")


def test_comprehensive_validation():
    """Test comprehensive password validation including all features."""
    print("Testing comprehensive password validation...")
    
    crypto_service = CryptoService()
    password_service = PasswordSecurityService(crypto_service)
    
    # Create some password history
    old_passwords = ["OldPassword1!", "OldPassword2!"]
    encrypted_history = []
    
    for password in old_passwords:
        _, encrypted_entry = password_service.hash_password_with_history(password)
        encrypted_history.append(encrypted_entry)
    
    # Test various password scenarios
    test_cases = [
        ("OldPassword1!", "Reused password"),
        ("password", "Weak and breached password"),
        ("MyNewStrongPassword2024!", "Strong new password"),
        ("short", "Too short"),
        ("VeryLongPasswordThatExceedsTheMaximumLengthLimitAndShouldBeRejectedByThePasswordPolicyValidationSystemBecauseItIsTooLongForSecurityReasons123!", "Too long")
    ]
    
    for password, description in test_cases:
        print(f"\nTesting: {description}")
        print(f"Password: '{password}'")
        
        try:
            result = password_service.validate_new_password(
                password, 
                user_inputs=["test@example.com", "testuser"],
                encrypted_history=encrypted_history
            )
            
            print(f"Valid: {result.is_valid}")
            if result.violations:
                print(f"Violations: {result.violations}")
            if result.strength_result:
                print(f"Strength Score: {result.strength_result.score}")
            print(f"Breached: {result.is_breached}")
            if result.breach_count is not None:
                print(f"Breach Count: {result.breach_count}")
                
        except Exception as e:
            print(f"Validation failed: {e}")
    
    print("\n✓ Comprehensive validation test completed\n")


def test_service_configuration():
    """Test service configuration and policy management."""
    print("Testing service configuration...")
    
    crypto_service = CryptoService()
    password_service = PasswordSecurityService(crypto_service)
    
    # Get current policy
    current_policy = password_service.get_password_policy()
    print("Current password policy:")
    for key, value in current_policy.items():
        print(f"  {key}: {value}")
    
    # Test policy update
    new_policy = {
        "min_length": 14,
        "max_length": 128,
        "require_uppercase": True,
        "require_lowercase": True,
        "require_numbers": True,
        "require_symbols": True,
        "min_strength_score": 4
    }
    
    try:
        password_service.update_password_policy(new_policy)
        print("✓ Policy updated successfully")
        
        updated_policy = password_service.get_password_policy()
        print(f"New minimum length: {updated_policy['min_length']}")
        print(f"New minimum strength score: {updated_policy['min_strength_score']}")
        
    except Exception as e:
        print(f"Policy update failed: {e}")
    
    # Get service info
    service_info = password_service.get_service_info()
    print("\nPassword security service info:")
    for key, value in service_info.items():
        print(f"  {key}: {value}")
    
    print("✓ Service configuration test completed\n")


def main():
    """Run all password security tests."""
    print("=== Password Security Service Test Suite ===\n")
    
    try:
        test_password_strength_validation()
        test_password_policy_validation()
        test_argon2id_hashing()
        test_password_history()
        test_breach_checking()
        test_comprehensive_validation()
        test_service_configuration()
        
        print("=== All tests completed successfully! ===")
        
    except Exception as e:
        print(f"Test suite failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()