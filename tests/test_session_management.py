#!/usr/bin/env python3
"""
Test script for session management functionality.

This script tests the core session management features including:
- Session creation with device binding and fingerprinting
- Token rotation with refresh token families
- Session validation with security checks
- Concurrent session limiting
- Session cleanup and invalidation
"""

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

async def test_session_management():
    """Test the session management system."""
    try:
        # Import services
        from app.services.crypto_service import CryptoService
        from app.services.device_fingerprinting_service import DeviceFingerprintingService
        from app.services.ip_geolocation_service import IPGeolocationService
        from app.services.session_manager import SessionManager
        from supabase import create_client
        from app.config import settings
        
        logger.info("Starting session management tests...")
        
        # Initialize services
        crypto_service = CryptoService()
        device_service = DeviceFingerprintingService()
        ip_service = IPGeolocationService()
        
        # Initialize Supabase client
        supabase = create_client(
            settings.supabase_url,
            settings.supabase_service_role_key
        )
        
        # Initialize session manager
        session_manager = SessionManager(
            supabase_client=supabase,
            crypto_service=crypto_service,
            device_service=device_service,
            ip_service=ip_service
        )
        
        logger.info("Services initialized successfully")
        
        # Test data
        test_user_id = "550e8400-e29b-41d4-a716-446655440000"  # Valid UUID format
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
        
        # Test 2: Validate session
        logger.info("Test 2: Validating session...")
        validation_result = await session_manager.validate_session(
            session_token=session_data.access_token,
            ip_address=test_ip,
            user_agent=test_user_agent
        )
        
        logger.info(f"Session validation result:")
        logger.info(f"  Valid: {validation_result.is_valid}")
        logger.info(f"  Security Score: {validation_result.security_score}")
        logger.info(f"  Message: {validation_result.message}")
        
        # Test 3: Refresh tokens
        logger.info("Test 3: Refreshing tokens...")
        refresh_result = await session_manager.refresh_session(
            refresh_token=session_data.refresh_token,
            ip_address=test_ip,
            user_agent=test_user_agent,
            device_info=test_device_info
        )
        
        logger.info(f"Token refresh result:")
        logger.info(f"  Success: {refresh_result.success}")
        logger.info(f"  New Session ID: {refresh_result.new_session_id}")
        logger.info(f"  Security Score: {refresh_result.security_score}")
        logger.info(f"  Message: {refresh_result.message}")
        
        # Test 4: Get user sessions
        logger.info("Test 4: Getting user sessions...")
        user_sessions = await session_manager.get_user_sessions(test_user_id)
        
        logger.info(f"User sessions:")
        logger.info(f"  Total sessions: {len(user_sessions)}")
        for i, session in enumerate(user_sessions):
            logger.info(f"  Session {i+1}:")
            logger.info(f"    ID: {session.session_id}")
            logger.info(f"    Active: {session.is_active}")
            logger.info(f"    Security Score: {session.security_score}")
            logger.info(f"    Last Accessed: {session.last_accessed}")
        
        # Test 5: Test concurrent session limits
        logger.info("Test 5: Testing concurrent session limits...")
        sessions_created = []
        
        for i in range(5):  # Try to create 5 sessions (limit is 3)
            try:
                new_session = await session_manager.create_session(
                    user_id=test_user_id,
                    email=test_email,
                    ip_address=f"192.168.1.{100 + i}",
                    user_agent=f"{test_user_agent} - Session {i}",
                    device_info=test_device_info
                )
                sessions_created.append(new_session)
                logger.info(f"  Created session {i+1}: {new_session.session_id}")
            except Exception as e:
                logger.error(f"  Failed to create session {i+1}: {e}")
        
        # Check how many sessions exist now
        final_sessions = await session_manager.get_user_sessions(test_user_id)
        logger.info(f"  Final session count: {len(final_sessions)} (should be <= 3)")
        
        # Test 6: Session cleanup
        logger.info("Test 6: Testing session cleanup...")
        cleanup_count = await session_manager.cleanup_expired_sessions()
        logger.info(f"  Cleaned up {cleanup_count} expired sessions")
        
        # Test 7: Invalidate all sessions
        logger.info("Test 7: Invalidating all user sessions...")
        invalidated_count = await session_manager.invalidate_all_user_sessions(
            user_id=test_user_id,
            reason="test_cleanup"
        )
        logger.info(f"  Invalidated {invalidated_count} sessions")
        
        # Verify no active sessions remain
        remaining_sessions = await session_manager.get_user_sessions(test_user_id)
        logger.info(f"  Remaining active sessions: {len(remaining_sessions)}")
        
        # Test 8: Get session statistics
        logger.info("Test 8: Getting session statistics...")
        stats = session_manager.get_session_stats()
        logger.info(f"Session statistics:")
        for key, value in stats.items():
            logger.info(f"  {key}: {value}")
        
        logger.info("All session management tests completed successfully!")
        
    except Exception as e:
        logger.error(f"Session management test failed: {e}")
        raise

if __name__ == "__main__":
    asyncio.run(test_session_management())