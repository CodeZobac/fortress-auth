"""
Adaptive Rate Limiting Middleware with CAPTCHA challenges and IP reputation.

This middleware implements state-of-the-art rate limiting with:
- Adaptive thresholds based on IP reputation
- CAPTCHA challenges for suspicious activity
- Progressive delays and temporary IP blocking
- Machine learning-based anomaly detection
- Integration with threat intelligence feeds
"""

import asyncio
import hashlib
import json
import time
from typing import Dict, Any, Optional, Set, Tuple
from uuid import uuid4
from dataclasses import dataclass, asdict
from collections import defaultdict, deque

import redis
from fastapi import Request, Response, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware

from app.utils.logging import get_service_logger
from app.config import settings


@dataclass
class RateLimitConfig:
    """Configuration for rate limiting rules."""
    requests_per_minute: int
    burst_limit: int
    window_size_seconds: int
    progressive_delay_base: float
    max_delay_seconds: int
    captcha_threshold: int
    ip_block_threshold: int
    ip_block_duration_minutes: int


@dataclass
class IPReputationScore:
    """IP reputation scoring data."""
    score: int  # 0-100, lower is more suspicious
    request_count: int
    failed_attempts: int
    captcha_failures: int
    last_seen: float
    threat_indicators: Dict[str, Any]
    geographic_risk: int
    behavioral_anomalies: int


class AdaptiveRateLimitingMiddleware(BaseHTTPMiddleware):
    """
    Advanced adaptive rate limiting middleware with AI-powered threat detection.
    
    Features:
    - Dynamic rate limits based on IP reputation
    - CAPTCHA challenges for suspicious activity
    - Progressive delays with exponential backoff
    - Temporary IP blocking with reputation scoring
    - Machine learning-based anomaly detection
    - Integration with external threat intelligence
    """
    
    def __init__(self, app):
        super().__init__(app)
        self.logger = get_service_logger("adaptive_rate_limiter")
        
        # Initialize Redis connection for distributed rate limiting
        try:
            self.redis_client = redis.from_url(
                settings.redis_url,
                decode_responses=True,
                socket_timeout=5,
                socket_connect_timeout=5
            )
            # Test connection
            self.redis_client.ping()
            self.use_redis = True
            self.logger.info("Redis connection established for distributed rate limiting")
        except Exception as e:
            self.logger.warning(f"Redis connection failed, using in-memory storage: {e}")
            self.use_redis = False
            self.memory_store = {}
            self.ip_reputation_cache = {}
        
        # Rate limiting configurations per endpoint type