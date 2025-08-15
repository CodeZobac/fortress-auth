#!/usr/bin/env python3
"""
Quick Integration Test for Task 18

This script performs a quick validation of the authentication system
to verify it's working correctly before full integration testing.
"""

import asyncio
import json
import time
import logging
from datetime import datetime
import aiohttp
import subprocess
import os

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

async def test_backend_health():
    """Test if backend is healthy"""
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get("http://localhost:8000/health", timeout=10) as response:
                if response.status == 200:
                    data = await response.json()
                    return data.get("status") == "healthy"
        return False
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        return False

async def test_basic_auth_flow():
    """Test basic authentication flow"""
    try:
        async with aiohttp.ClientSession() as session:
            # Test user registration
            test_user = {
                "email": f"quicktest_{int(time.time())}@example.com",
                "password": "QuickTest123!",
                "device_info": {"device_id": "quick_test"}
            }
            
            # Register
            async with session.post(
                "http://localhost:8000/api/v1/register",
                json=test_user
            ) as response:
                if response.status != 200:
                    logger.error(f"Registration failed: {response.status}")
                    return False
                
                reg_data = await response.json()
                if not reg_data.get("success"):
                    logger.error(f"Registration not successful: {reg_data}")
                    return False
            
            # Login
            async with session.post(
                "http://localhost:8000/api/v1/login",
                json=test_user
            ) as response:
                if response.status != 200:
                    logger.error(f"Login failed: {response.status}")
                    return False
                
                login_data = await response.json()
                if not login_data.get("success") or not login_data.get("access_token"):
                    logger.error(f"Login not successful: {login_data}")
                    return False
                
                logger.info("✅ Basic auth flow working")
                return True
                
    except Exception as e:
        logger.error(f"Auth flow test failed: {e}")
        return False

async def start_backend_if_needed():
    """Start backend service if not running"""
    if await test_backend_health():
        logger.info("Backend service already running")
        return True
    
    logger.info("Starting backend service...")
    try:
        # Start backend
        process = subprocess.Popen([
            "uv", "run", "uvicorn", "main:app",
            "--host", "0.0.0.0",
            "--port", "8000"
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        
        # Wait for startup
        await asyncio.sleep(10)
        
        # Check if it's running
        if await test_backend_health():
            logger.info("✅ Backend service started successfully")
            return True
        else:
            logger.error("❌ Backend service failed to start properly")
            return False
            
    except Exception as e:
        logger.error(f"Failed to start backend: {e}")
        return False

async def run_quick_tests():
    """Run quick integration tests"""
    logger.info("🚀 Running Quick Integration Tests for Task 18")
    logger.info("=" * 60)
    
    start_time = time.time()
    
    # Test 1: Start backend service
    logger.info("1. Starting/checking backend service...")
    if not await start_backend_if_needed():
        logger.error("❌ Backend service not available")
        return False
    
    # Test 2: Health check
    logger.info("2. Testing health endpoint...")
    if not await test_backend_health():
        logger.error("❌ Health check failed")
        return False
    logger.info("✅ Health check passed")
    
    # Test 3: Basic auth flow
    logger.info("3. Testing basic authentication flow...")
    if not await test_basic_auth_flow():
        logger.error("❌ Basic auth flow failed")
        return False
    logger.info("✅ Basic auth flow passed")
    
    # Test 4: Check environment
    logger.info("4. Checking environment variables...")
    required_vars = ["SUPABASE_URL", "SUPABASE_ANON_KEY", "SUPABASE_SERVICE_ROLE_KEY"]
    missing_vars = [var for var in required_vars if not os.getenv(var)]
    
    if missing_vars:
        logger.warning(f"⚠️  Missing environment variables: {missing_vars}")
    else:
        logger.info("✅ Environment variables configured")
    
    duration = time.time() - start_time
    
    logger.info("=" * 60)
    logger.info(f"🎉 Quick integration tests completed in {duration:.2f}s")
    logger.info("✅ Authentication system is working correctly")
    logger.info("🚀 Ready for full Task 18 execution")
    
    return True

async def main():
    """Main execution"""
    try:
        success = await run_quick_tests()
        
        if success:
            print("\n🎉 QUICK INTEGRATION TESTS PASSED!")
            print("✅ Authentication system is working")
            print("🚀 System is ready for Task 18 execution")
            
            # Create a simple results file
            results = {
                "quick_test_passed": True,
                "timestamp": datetime.now().isoformat(),
                "backend_healthy": True,
                "auth_flow_working": True,
                "ready_for_task_18": True
            }
            
            with open("quick_test_results.json", "w") as f:
                json.dump(results, f, indent=2)
            
            return 0
        else:
            print("\n❌ QUICK INTEGRATION TESTS FAILED!")
            print("🔧 Fix issues before running full Task 18")
            return 1
            
    except Exception as e:
        logger.error(f"Quick tests failed: {e}")
        print(f"\n💥 ERROR: {e}")
        return 1

if __name__ == "__main__":
    exit_code = asyncio.run(main())
    exit(exit_code)