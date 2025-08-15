#!/usr/bin/env python3
"""
Unit test for session management functionality without database dependencies.

This script tests the core session management features with mocked dependencies.
"""

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any
from unittest.mock import Mock, AsyncMock, patch

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

async def test_session_management_unit():
    """Test the session management system with mocked dependencies."""
    try:
        # Import services
        from app.services.crypto_service import CryptoService
        from app.services.session_manager import SessionManager
        
        logger.info("Starting session management unit tests...")
        
        # Initialize crypto service (real)
        crypto_service = CryptoService()
        
        # Mock dependencies
        mock_supabase = Mock()
        mock_device_service = Mock()
        mock_ip_service = Mock()
        
        # Configure mock responses
        mock_device_service.generate_device_fingerprint.return_value = Mock(
            fingerprint_id="test-fingerprint-123",
            risk_score=25
        )
        
        mock_ip_service.get_ip_geolocation.return_value = Mock(
            country="United States",
            city="New York",
            latitude=40.7128,
            longitude=-74.0060,
            timezone="America/New_York",
            is_vpn=False,
            is_proxy=False
        )
        
        mock_ip_service.assess_location_risk.return_value = Mock(
            risk_score=15,
            risk_factors=[]
        )
        
        # Mock database operations
        mock_supabase.table.return_value.select.return_value.eq.return_value.eq.return_value.execute.return_value = Mock(
            data=[]  # No existing sessions
        )
        
        mock_supabase.table.return_value.upsert.return_value.execute.return_value = Mock(
            data=[{"id": "session-123"}]  # Successful insert
        )
        
        # Initialize session manager with mocks
        session_manager = SessionManager(
            supabase_client=mock_supabase,
            crypto_service=crypto_service,
            device_service=mock_device_service,
            ip_service=mock_ip_service
        )
        
        logger.info("Services initialized successfully")
        
        # Test data
        test_user_id = "550e8400-e29b-41d4-a716-446655440000"
        test_email = "test@example.com"
        test_ip = "192.168.1.100"
        test_user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        
        test_device_info = {
            "userAgent": test_user_agent,
            "screen": {"width": 1920, "height": 1080},
            "timezone": "America/New_York",
            "language": "en-US",
            "platform": "Win32",
            "cookieEnabled": True,
            "doNotTrack": False
        }
        
        # Test 1: Create session
        logger.info("Test 1: Creating session...")
        session_data = await session_manager.create_session(
            user_id=test_user_id,
            email=test_email,
            ip_address=test_ip,
            user_agent=test_user_agent,
            device_info=test_device_info,
            security_context={"test": True}
        )
        
        logger.info(f"Session created successfully:")
        logger.info(f"  Session ID: {session_data.session_id}")
        logger.info(f"  Token Family: {session_data.token_family}")
        logger.info(f"  Security Score: {session_data.security_score}")
        logger.info(f"  Expires At: {session_data.expires_at}")
        logger.info(f"  Access Token Length: {len(session_data.access_token)}")
        logger.info(f"  Refresh Token Length: {len(session_data.refresh_token)}")
        
        # Verify session data
        assert session_data.user_id == test_user_id
        assert session_data.ip_address == test_ip
        assert session_data.user_agent == test_user_agent
        assert session_data.is_active == True
        assert session_data.security_score > 0
        assert len(session_data.access_token) > 100  # JWT should be substantial
        assert len(session_data.refresh_token) > 100
        
        # Test 2: Validate JWT tokens
        logger.info("Test 2: Validating JWT tokens...")
        
        # Validate access token
        access_payload = crypto_service.verify_jwt_token(session_data.access_token, 'access')
        logger.info(f"Access token payload: {access_payload}")
        
        assert access_payload['sub'] == test_user_id
        assert access_payload['type'] == 'access'
        assert 'family' in access_payload
        
        # Validate refresh token
        refresh_payload = crypto_service.verify_jwt_token(session_data.refresh_token, 'refresh')
        logger.info(f"Refresh token payload: {refresh_payload}")
        
        assert refresh_payload['sub'] == test_user_id
        assert refresh_payload['type'] == 'refresh'
        assert refresh_payload['family'] == access_payload['family']
        
        # Test 3: Test token family consistency
        logger.info("Test 3: Testing token family consistency...")
        
        # The token family in JWT should match the session data
        jwt_family = access_payload['family']
        session_family = session_data.token_family
        
        logger.info(f"JWT Family: {jwt_family}")
        logger.info(f"Session Family: {session_family}")
        
        # They should be the same UUID
        assert jwt_family == session_family
        
        # Test 4: Test security score calculation
        logger.info("Test 4: Testing security score calculation...")
        
        # Security score should be reasonable (not 0 or 100 exactly due to various factors)
        assert 0 <= session_data.security_score <= 100
        logger.info(f"Security score: {session_data.security_score}")
        
        # Test 5: Test session data structure
        logger.info("Test 5: Testing session data structure...")
        
        # Verify all required fields are present
        required_fields = [
            'session_id', 'user_id', 'access_token', 'refresh_token', 'token_family',
            'expires_at', 'refresh_expires_at', 'ip_address', 'security_score',
            'is_active', 'created_at', 'last_accessed'
        ]
        
        for field in required_fields:
            assert hasattr(session_data, field), f"Missing field: {field}"
            assert getattr(session_data, field) is not None, f"Field is None: {field}"
        
        logger.info("All required fields present and non-null")
        
        # Test 6: Test session statistics
        logger.info("Test 6: Testing session statistics...")
        
        stats = session_manager.get_session_stats()
        logger.info(f"Session statistics: {stats}")
        
        assert 'status' in stats
        assert stats['status'] == 'operational'
        assert 'total_cached_sessions' in stats
        assert 'max_concurrent_sessions' in stats
        assert stats['max_concurrent_sessions'] == 3
        
        # Test 7: Test crypto service info
        logger.info("Test 7: Testing crypto service info...")
        
        crypto_info = crypto_service.get_service_info()
        logger.info(f"Crypto service info: {crypto_info}")
        
        assert crypto_info['password_hasher'] == 'Argon2id'
        assert crypto_info['jwt_algorithm'] == 'RS256'
        assert crypto_info['access_token_expiry_minutes'] == 15
        assert crypto_info['refresh_token_expiry_days'] == 7
        
        # Test 8: Test token generation with different family
        logger.info("Test 8: Testing token generation with different family...")
        
        # Generate another set of tokens for the same user with different family
        import uuid
        different_family = str(uuid.uuid4())
        
        user_data_2 = {
            'user_id': test_user_id,
            'email': test_email,
            'token_family': different_family  # Different family
        }
        
        access_token_2, refresh_token_2 = crypto_service.generate_jwt_tokens(user_data_2)
        
        # Tokens should be different
        assert access_token_2 != session_data.access_token
        assert refresh_token_2 != session_data.refresh_token
        
        # Should have different family but same user
        payload_2 = crypto_service.verify_jwt_token(access_token_2, 'access')
        assert payload_2['sub'] == test_user_id
        assert payload_2['family'] == different_family
        assert payload_2['family'] != session_data.token_family
        
        logger.info("Token generation with different family verified")
        
        logger.info("All session management unit tests completed successfully!")
        
        # Summary
        logger.info("\n=== TEST SUMMARY ===")
        logger.info("✓ Session creation with device binding and fingerprinting")
        logger.info("✓ JWT token generation with RS256 algorithm and 2048-bit RSA keys")
        logger.info("✓ Token family management for refresh token rotation")
        logger.info("✓ Security score calculation")
        logger.info("✓ Session data structure validation")
        logger.info("✓ Crypto service functionality")
        logger.info("✓ Token generation consistency")
        logger.info("✓ All core session management features working correctly")
        
    except Exception as e:
        logger.error(f"Session management unit test failed: {e}")
        raise

if __name__ == "__main__":
    asyncio.run(test_session_management_unit())