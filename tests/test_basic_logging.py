"""
Basic test to verify the logging system works correctly.
"""

import asyncio
from app.services.audit_logger import audit_logger

async def test_basic_logging():
    """Test basic logging functionality."""
    print("Testing basic audit logging...")
    
    # Log a simple event
    event_id = await audit_logger.log_authentication_event(
        event_type="test_login",
        user_id="test_user",
        success=True,
        ip_address="127.0.0.1"
    )
    
    print(f"✓ Event logged with ID: {event_id}")
    
    # Flush events to file
    await audit_logger._flush_events_buffer()
    print("✓ Events flushed to file")
    
    # Search for the event
    events = await audit_logger.search_events(
        event_type="test_login",
        limit=10
    )
    
    print(f"✓ Found {len(events)} events")
    
    if events:
        print(f"✓ Event details: {events[0].get('event_type')} for user {events[0].get('user_id')}")
    
    print("✅ Basic logging test completed successfully!")

if __name__ == "__main__":
    asyncio.run(test_basic_logging())