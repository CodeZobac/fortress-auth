#!/usr/bin/env python3
"""
Simple verification script for threat detection components.
"""

import sys
import os

# Add the app directory to Python path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'app'))

def test_imports():
    """Test that all threat detection components can be imported."""
    
    print("🔍 Testing threat detection component imports...")
    
    try:
        # Test threat detector import
        from app.services.threat_detector import ThreatDetectionEngine, SecurityEvent, ThreatLevel
        print("✅ Threat detector imported successfully")
        
        # Test AI threat intelligence import
        from app.services.ai_threat_intelligence import AIThreatIntelligenceService, BehavioralPattern
        print("✅ AI threat intelligence imported successfully")
        
        # Test audit logger import
        from app.services.audit_logger import AuditLogger, AuditEvent, AuditEventCategory
        print("✅ Audit logger imported successfully")
        
        # Test threat monitoring service import
        from app.services.threat_monitoring_service import ThreatMonitoringService, ThreatMonitoringResult
        print("✅ Threat monitoring service imported successfully")
        
        print("\n🎉 All threat detection components imported successfully!")
        return True
        
    except ImportError as e:
        print(f"❌ Import error: {e}")
        return False
    except Exception as e:
        print(f"❌ Unexpected error: {e}")
        return False

def test_basic_functionality():
    """Test basic functionality of threat detection components."""
    
    print("\n🔧 Testing basic functionality...")
    
    try:
        from app.services.threat_detector import ThreatDetectionEngine
        from app.services.ai_threat_intelligence import AIThreatIntelligenceService, BehavioralPattern
        from app.services.audit_logger import AuditLogger
        
        # Test threat detector initialization
        threat_detector = ThreatDetectionEngine()
        print("✅ Threat detector instance created")
        
        # Test AI service initialization
        ai_service = AIThreatIntelligenceService()
        print("✅ AI threat intelligence service instance created")
        
        # Test audit logger initialization
        audit_logger = AuditLogger()
        print("✅ Audit logger instance created")
        
        # Test behavioral pattern creation
        pattern = BehavioralPattern(
            user_id="test-user",
            ip_address="192.168.1.1",
            time_window="15_minutes",
            login_attempts=5,
            failed_attempts=2,
            unique_user_agents=1,
            geographic_locations=["US"],
            time_patterns=[10, 11, 12],
            success_rate=0.6,
            velocity_score=2.5
        )
        print("✅ Behavioral pattern created successfully")
        
        print("\n🎉 Basic functionality tests passed!")
        return True
        
    except Exception as e:
        print(f"❌ Functionality test error: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_configuration():
    """Test configuration loading."""
    
    print("\n⚙️  Testing configuration...")
    
    try:
        from app.config import settings
        
        print(f"✅ Configuration loaded:")
        print(f"   - Environment: {settings.environment}")
        print(f"   - Threat detection enabled: {settings.threat_detection_enabled}")
        print(f"   - AI analysis enabled: {settings.ai_threat_analysis_enabled}")
        print(f"   - Max login attempts: {settings.max_login_attempts}")
        print(f"   - Audit log path: {settings.audit_log_path}")
        
        return True
        
    except Exception as e:
        print(f"❌ Configuration test error: {e}")
        return False

def main():
    """Run all verification tests."""
    
    print("🚀 Threat Detection System Verification")
    print("=" * 50)
    
    # Test imports
    imports_ok = test_imports()
    
    # Test basic functionality
    functionality_ok = test_basic_functionality()
    
    # Test configuration
    config_ok = test_configuration()
    
    print("\n" + "=" * 50)
    
    if imports_ok and functionality_ok and config_ok:
        print("🎉 ALL VERIFICATION TESTS PASSED!")
        print("✅ Threat detection system is ready for use")
        return 0
    else:
        print("❌ Some verification tests failed")
        print("⚠️  Please review the errors above")
        return 1

if __name__ == "__main__":
    sys.exit(main())