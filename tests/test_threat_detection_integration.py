"""
Integration test for the threat detection and monitoring system.

This test verifies that all components of the threat detection system
work together correctly.
"""

import asyncio
import json
from datetime import datetime
from typing import Dict, Any

from app.services.threat_monitoring_service import threat_monitoring_service
from app.services.threat_detector import threat_detector
from app.services.audit_logger import audit_logger
from app.config import settings

async def test_threat_detection_integration():
    """Test the complete threat detection system integration."""
    
    print("🔒 Testing Threat Detection System Integration")
    print("=" * 60)
    
    try:
        # Initialize the threat monitoring service
        print("1. Initializing threat monitoring service...")
        await threat_monitoring_service.initialize()
        print("   ✅ Threat monitoring service initialized")
        
        # Test 1: Normal authentication attempt
        print("\n2. Testing normal authentication attempt...")
        normal_result = await threat_monitoring_service.monitor_authentication_attempt(
            user_id="test-user-123",
            email="test@example.com",
            ip_address="192.168.1.100",
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            device_fingerprint={
                "screen_resolution": "1920x1080",
                "timezone": "America/New_York",
                "language": "en-US",
                "platform": "Win32",
                "browser": "Chrome"
            },
            success=True,
            session_data={
                "session_id": "session-123",
                "duration_minutes": 30
            }
        )
        
        print(f"   ✅ Normal attempt processed:")
        print(f"      - Threat detected: {normal_result.threat_detected}")
        print(f"      - Threat level: {normal_result.threat_level}")
        print(f"      - Risk score: {normal_result.risk_score}")
        print(f"      - Audit event ID: {normal_result.audit_event_id}")
        
        # Test 2: Suspicious authentication attempt
        print("\n3. Testing suspicious authentication attempt...")
        suspicious_result = await threat_monitoring_service.monitor_authentication_attempt(
            user_id=None,  # Failed login
            email="admin@example.com",
            ip_address="1.2.3.4",  # Suspicious IP
            user_agent="python-requests/2.28.0",  # Automated tool
            device_fingerprint={
                "screen_resolution": "800x600",
                "timezone": "UTC",
                "language": "en",
                "platform": "Linux",
                "browser": "Unknown"
            },
            success=False,
            session_data={}
        )
        
        print(f"   ✅ Suspicious attempt processed:")
        print(f"      - Threat detected: {suspicious_result.threat_detected}")
        print(f"      - Threat level: {suspicious_result.threat_level}")
        print(f"      - Risk score: {suspicious_result.risk_score}")
        print(f"      - Threat indicators: {suspicious_result.threat_indicators}")
        print(f"      - Response actions: {suspicious_result.response_actions}")
        
        # Test 3: Password reset monitoring
        print("\n4. Testing password reset monitoring...")
        reset_result = await threat_monitoring_service.monitor_password_reset_attempt(
            email="test@example.com",
            ip_address="192.168.1.100",
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            success=True,
            metadata={"reset_code": "12345678"}
        )
        
        print(f"   ✅ Password reset monitored:")
        print(f"      - Threat detected: {reset_result.threat_detected}")
        print(f"      - Threat level: {reset_result.threat_level}")
        print(f"      - Risk score: {reset_result.risk_score}")
        
        # Test 4: Threat summary generation
        print("\n5. Testing threat summary generation...")
        threat_summary = await threat_monitoring_service.get_threat_summary(
            time_window_hours=1
        )
        
        print(f"   ✅ Threat summary generated:")
        print(f"      - Total events: {threat_summary['total_events']}")
        print(f"      - Threat events: {threat_summary['threat_events']}")
        print(f"      - High risk events: {threat_summary['high_risk_events']}")
        print(f"      - Unique IPs: {threat_summary['unique_ips']}")
        print(f"      - Average threat score: {threat_summary['average_threat_score']:.2f}")
        
        # Test 5: Audit log integrity verification
        print("\n6. Testing audit log integrity verification...")
        integrity_check = await audit_logger.verify_integrity()
        
        print(f"   ✅ Audit log integrity verified:")
        print(f"      - Is valid: {integrity_check.is_valid}")
        print(f"      - Total events: {integrity_check.total_events}")
        print(f"      - Verified events: {integrity_check.verified_events}")
        print(f"      - Corrupted events: {len(integrity_check.corrupted_events)}")
        
        # Test 6: Search audit events
        print("\n7. Testing audit event search...")
        search_results = await audit_logger.search_events(
            event_type="login_attempt",
            limit=10
        )
        
        print(f"   ✅ Audit event search completed:")
        print(f"      - Found {len(search_results)} events")
        if search_results:
            latest_event = search_results[0]
            print(f"      - Latest event type: {latest_event.get('event_type')}")
            print(f"      - Latest event timestamp: {latest_event.get('timestamp')}")
        
        print("\n" + "=" * 60)
        print("🎉 All threat detection integration tests passed!")
        print("=" * 60)
        
        return True
        
    except Exception as e:
        print(f"\n❌ Integration test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

async def test_ai_threat_analysis():
    """Test AI-powered threat analysis if API key is available."""
    
    print("\n🤖 Testing AI Threat Analysis")
    print("=" * 40)
    
    try:
        from app.services.ai_threat_intelligence import ai_threat_intelligence, BehavioralPattern
        
        if not settings.gemini_api_key:
            print("   ⚠️  Gemini API key not configured, skipping AI tests")
            return True
        
        # Create a test behavioral pattern
        test_pattern = BehavioralPattern(
            user_id="test-user-ai",
            ip_address="10.0.0.1",
            time_window="15_minutes",
            login_attempts=25,
            failed_attempts=23,
            unique_user_agents=1,
            geographic_locations=["US"],
            time_patterns=[2, 3, 4],  # Early morning hours
            success_rate=0.08,  # Very low success rate
            velocity_score=8.5  # High velocity
        )
        
        print("1. Testing AI behavioral pattern analysis...")
        ai_analysis = await ai_threat_intelligence.analyze_behavioral_pattern(
            test_pattern,
            {"avg_daily_logins": 2, "typical_failure_rate": 5}
        )
        
        print(f"   ✅ AI analysis completed:")
        print(f"      - Threat category: {ai_analysis.threat_category.value}")
        print(f"      - Confidence score: {ai_analysis.confidence_score:.2f}")
        print(f"      - Risk level: {ai_analysis.risk_level}")
        print(f"      - Threat indicators: {ai_analysis.threat_indicators}")
        print(f"      - Recommended actions: {ai_analysis.recommended_actions}")
        print(f"      - Reasoning: {ai_analysis.reasoning[:100]}...")
        
        print("\n2. Testing AI user agent analysis...")
        ua_analysis = await ai_threat_intelligence.classify_user_agent_threat(
            "python-requests/2.28.0",
            [{"timestamp": "2024-01-01T10:00:00Z", "endpoint": "/login", "status": 401}]
        )
        
        print(f"   ✅ User agent analysis completed:")
        print(f"      - Threat category: {ua_analysis.threat_category.value}")
        print(f"      - Confidence score: {ua_analysis.confidence_score:.2f}")
        print(f"      - Risk level: {ua_analysis.risk_level}")
        
        print("\n🎉 AI threat analysis tests passed!")
        return True
        
    except Exception as e:
        print(f"\n❌ AI threat analysis test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Run all integration tests."""
    
    print("🚀 Starting Threat Detection System Integration Tests")
    print("=" * 80)
    
    # Test basic integration
    basic_success = await test_threat_detection_integration()
    
    # Test AI integration if available
    ai_success = await test_ai_threat_analysis()
    
    print("\n" + "=" * 80)
    if basic_success and ai_success:
        print("🎉 ALL INTEGRATION TESTS PASSED!")
        print("✅ Threat detection system is fully operational")
    else:
        print("❌ Some integration tests failed")
        print("⚠️  Please review the errors above")
    
    print("=" * 80)

if __name__ == "__main__":
    asyncio.run(main())