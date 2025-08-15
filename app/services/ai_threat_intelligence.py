"""
AI-Powered Threat Intelligence Service using Lightweight Cloud LLM APIs.

This module implements AI-enhanced threat detection using cost-effective cloud LLM APIs
such as Gemini Flash Lite for:
- Behavioral pattern analysis
- Threat classification and scoring
- Anomaly detection enhancement
- Security event correlation
- Automated threat response recommendations
"""

import asyncio
import json
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import logging
import httpx
import hashlib

from app.config import settings
from app.utils.logging import get_service_logger

logger = get_service_logger("ai_threat_intelligence")


class ThreatCategory(Enum):
    """AI-identified threat categories."""
    CREDENTIAL_STUFFING = "credential_stuffing"
    BRUTE_FORCE = "brute_force"
    ACCOUNT_TAKEOVER = "account_takeover"
    SUSPICIOUS_BEHAVIOR = "suspicious_behavior"
    AUTOMATED_ATTACK = "automated_attack"
    SOCIAL_ENGINEERING = "social_engineering"
    INSIDER_THREAT = "insider_threat"
    UNKNOWN = "unknown"


@dataclass
class AIThreatAnalysis:
    """AI threat analysis result."""
    threat_category: ThreatCategory
    confidence_score: float
    risk_level: str
    threat_indicators: List[str]
    recommended_actions: List[str]
    reasoning: str
    analysis_timestamp: datetime


@dataclass
class BehavioralPattern:
    """Behavioral pattern for AI analysis."""
    user_id: Optional[str]
    ip_address: str
    time_window: str
    login_attempts: int
    failed_attempts: int
    unique_user_agents: int
    geographic_locations: List[str]
    time_patterns: List[int]
    success_rate: float
    velocity_score: float


class AIThreatIntelligenceService:
    """
    AI-powered threat intelligence service using lightweight cloud LLM APIs.
    
    Leverages cost-effective AI models for enhanced threat detection,
    behavioral analysis, and automated security response recommendations.
    """
    
    def __init__(self):
        self.api_key = getattr(settings, 'GEMINI_API_KEY', None)
        self.api_endpoint = "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash-latest:generateContent"
        self.client = httpx.AsyncClient(timeout=30.0)
        self.analysis_cache: Dict[str, AIThreatAnalysis] = {}
        self.cache_ttl = 300  # 5 minutes
        
    async def analyze_behavioral_pattern(
        self,
        pattern: BehavioralPattern,
        historical_context: Optional[Dict[str, Any]] = None
    ) -> AIThreatAnalysis:
        """
        Analyze behavioral patterns using AI to identify threats.
        
        Args:
            pattern: Behavioral pattern data
            historical_context: Historical context for analysis
            
        Returns:
            AI threat analysis result
        """
        try:
            # Create cache key
            cache_key = self._create_cache_key(pattern)
            
            # Check cache first
            if cache_key in self.analysis_cache:
                cached_analysis = self.analysis_cache[cache_key]
                if (datetime.utcnow() - cached_analysis.analysis_timestamp).seconds < self.cache_ttl:
                    return cached_analysis
            
            # Prepare AI prompt
            prompt = self._create_behavioral_analysis_prompt(pattern, historical_context)
            
            # Call AI service
            ai_response = await self._call_ai_service(prompt)
            
            # Parse AI response
            analysis = self._parse_ai_response(ai_response)
            
            # Cache result
            self.analysis_cache[cache_key] = analysis
            
            # Log analysis
            logger.info(
                f"AI threat analysis completed: category={analysis.threat_category.value}, "
                f"confidence={analysis.confidence_score}, risk={analysis.risk_level}"
            )
            
            return analysis
            
        except Exception as e:
            logger.error(f"Error in AI behavioral pattern analysis: {e}")
            return self._create_fallback_analysis(pattern)
    
    async def analyze_security_event_correlation(
        self,
        events: List[Dict[str, Any]],
        time_window_hours: int = 24
    ) -> AIThreatAnalysis:
        """
        Analyze correlation between security events using AI.
        
        Args:
            events: List of security events to analyze
            time_window_hours: Time window for correlation analysis
            
        Returns:
            AI threat analysis result
        """
        try:
            if not events:
                return self._create_fallback_analysis()
            
            # Prepare correlation analysis prompt
            prompt = self._create_correlation_analysis_prompt(events, time_window_hours)
            
            # Call AI service
            ai_response = await self._call_ai_service(prompt)
            
            # Parse AI response
            analysis = self._parse_ai_response(ai_response)
            
            logger.info(
                f"AI event correlation analysis completed: "
                f"events_analyzed={len(events)}, "
                f"threat_category={analysis.threat_category.value}"
            )
            
            return analysis
            
        except Exception as e:
            logger.error(f"Error in AI event correlation analysis: {e}")
            return self._create_fallback_analysis()
    
    async def generate_threat_response_recommendations(
        self,
        threat_analysis: AIThreatAnalysis,
        current_security_posture: Dict[str, Any]
    ) -> List[str]:
        """
        Generate AI-powered threat response recommendations.
        
        Args:
            threat_analysis: Current threat analysis
            current_security_posture: Current security configuration
            
        Returns:
            List of recommended security actions
        """
        try:
            # Prepare response recommendation prompt
            prompt = self._create_response_recommendation_prompt(
                threat_analysis, current_security_posture
            )
            
            # Call AI service
            ai_response = await self._call_ai_service(prompt)
            
            # Parse recommendations
            recommendations = self._parse_recommendations_response(ai_response)
            
            logger.info(f"AI generated {len(recommendations)} threat response recommendations")
            
            return recommendations
            
        except Exception as e:
            logger.error(f"Error generating AI threat response recommendations: {e}")
            return self._get_fallback_recommendations(threat_analysis)
    
    async def classify_user_agent_threat(
        self,
        user_agent: str,
        request_patterns: List[Dict[str, Any]]
    ) -> AIThreatAnalysis:
        """
        Classify user agent and request patterns for threat detection.
        
        Args:
            user_agent: User agent string to analyze
            request_patterns: Associated request patterns
            
        Returns:
            AI threat analysis result
        """
        try:
            # Prepare user agent analysis prompt
            prompt = self._create_user_agent_analysis_prompt(user_agent, request_patterns)
            
            # Call AI service
            ai_response = await self._call_ai_service(prompt)
            
            # Parse AI response
            analysis = self._parse_ai_response(ai_response)
            
            logger.info(
                f"AI user agent analysis completed: "
                f"threat_category={analysis.threat_category.value}, "
                f"confidence={analysis.confidence_score}"
            )
            
            return analysis
            
        except Exception as e:
            logger.error(f"Error in AI user agent analysis: {e}")
            return self._create_fallback_analysis()
    
    def _create_behavioral_analysis_prompt(
        self,
        pattern: BehavioralPattern,
        historical_context: Optional[Dict[str, Any]]
    ) -> str:
        """Create AI prompt for behavioral pattern analysis."""
        
        context_info = ""
        if historical_context:
            context_info = f"""
Historical Context:
- Average daily logins: {historical_context.get('avg_daily_logins', 'unknown')}
- Typical failure rate: {historical_context.get('typical_failure_rate', 'unknown')}%
- Known geographic regions: {historical_context.get('known_regions', [])}
- Account age: {historical_context.get('account_age_days', 'unknown')} days
"""
        
        prompt = f"""
You are a cybersecurity expert analyzing authentication patterns for threat detection.

Analyze the following behavioral pattern and determine if it represents a security threat:

Pattern Analysis:
- IP Address: {pattern.ip_address}
- User ID: {pattern.user_id or 'Unknown/Multiple'}
- Time Window: {pattern.time_window}
- Total Login Attempts: {pattern.login_attempts}
- Failed Attempts: {pattern.failed_attempts}
- Success Rate: {pattern.success_rate:.2%}
- Unique User Agents: {pattern.unique_user_agents}
- Geographic Locations: {pattern.geographic_locations}
- Time Patterns (hours): {pattern.time_patterns}
- Velocity Score: {pattern.velocity_score}

{context_info}

Please analyze this pattern and provide a JSON response with the following structure:
{{
    "threat_category": "one of: credential_stuffing, brute_force, account_takeover, suspicious_behavior, automated_attack, social_engineering, insider_threat, unknown",
    "confidence_score": "float between 0.0 and 1.0",
    "risk_level": "one of: low, medium, high, critical",
    "threat_indicators": ["list of specific threat indicators identified"],
    "recommended_actions": ["list of recommended security actions"],
    "reasoning": "detailed explanation of the analysis and decision"
}}

Focus on identifying patterns typical of:
1. Credential stuffing (high volume, low success rate, multiple users)
2. Brute force attacks (repeated attempts, single user focus)
3. Account takeover attempts (unusual locations, device changes)
4. Automated attacks (consistent timing, suspicious user agents)

Consider velocity, geographic anomalies, time patterns, and success rates in your analysis.
"""
        
        return prompt
    
    def _create_correlation_analysis_prompt(
        self,
        events: List[Dict[str, Any]],
        time_window_hours: int
    ) -> str:
        """Create AI prompt for security event correlation analysis."""
        
        # Summarize events for AI analysis
        event_summary = []
        for i, event in enumerate(events[:20]):  # Limit to first 20 events
            summary = {
                "event_type": event.get("event_type", "unknown"),
                "timestamp": event.get("timestamp", "unknown"),
                "ip_address": event.get("ip_address", "unknown"),
                "user_id": event.get("user_id", "unknown"),
                "success": event.get("success", False),
                "threat_score": event.get("threat_score", 0)
            }
            event_summary.append(summary)
        
        prompt = f"""
You are a cybersecurity expert analyzing correlated security events for threat detection.

Analyze the following security events that occurred within a {time_window_hours}-hour window:

Security Events ({len(events)} total, showing first 20):
{json.dumps(event_summary, indent=2)}

Please analyze these events for correlation patterns and provide a JSON response:
{{
    "threat_category": "one of: credential_stuffing, brute_force, account_takeover, suspicious_behavior, automated_attack, social_engineering, insider_threat, unknown",
    "confidence_score": "float between 0.0 and 1.0",
    "risk_level": "one of: low, medium, high, critical",
    "threat_indicators": ["list of correlation patterns identified"],
    "recommended_actions": ["list of recommended security actions"],
    "reasoning": "detailed explanation of the correlation analysis"
}}

Look for patterns such as:
1. Distributed attacks across multiple IPs
2. Coordinated timing patterns
3. Progressive escalation in threat scores
4. Geographic clustering or dispersion
5. User targeting patterns
6. Attack methodology evolution

Consider the temporal relationships, IP distributions, user targeting, and threat score progressions.
"""
        
        return prompt
    
    def _create_response_recommendation_prompt(
        self,
        threat_analysis: AIThreatAnalysis,
        security_posture: Dict[str, Any]
    ) -> str:
        """Create AI prompt for threat response recommendations."""
        
        prompt = f"""
You are a cybersecurity expert providing threat response recommendations.

Current Threat Analysis:
- Threat Category: {threat_analysis.threat_category.value}
- Confidence Score: {threat_analysis.confidence_score}
- Risk Level: {threat_analysis.risk_level}
- Threat Indicators: {threat_analysis.threat_indicators}
- Current Reasoning: {threat_analysis.reasoning}

Current Security Posture:
{json.dumps(security_posture, indent=2)}

Provide specific, actionable security response recommendations in JSON format:
{{
    "immediate_actions": ["list of actions to take immediately"],
    "short_term_actions": ["list of actions for next 24 hours"],
    "long_term_improvements": ["list of strategic security improvements"],
    "monitoring_enhancements": ["list of monitoring improvements"],
    "user_communications": ["list of user notification recommendations"]
}}

Consider:
1. Proportional response to threat level
2. Minimizing user impact while maintaining security
3. Evidence preservation for potential investigation
4. Prevention of similar future attacks
5. Compliance and audit requirements

Prioritize actions that provide maximum security benefit with minimal operational disruption.
"""
        
        return prompt
    
    def _create_user_agent_analysis_prompt(
        self,
        user_agent: str,
        request_patterns: List[Dict[str, Any]]
    ) -> str:
        """Create AI prompt for user agent threat analysis."""
        
        prompt = f"""
You are a cybersecurity expert analyzing user agents and request patterns for threat detection.

User Agent String:
{user_agent}

Associated Request Patterns:
{json.dumps(request_patterns[:10], indent=2)}

Analyze this user agent and request patterns for threats and provide JSON response:
{{
    "threat_category": "one of: credential_stuffing, brute_force, account_takeover, suspicious_behavior, automated_attack, social_engineering, insider_threat, unknown",
    "confidence_score": "float between 0.0 and 1.0",
    "risk_level": "one of: low, medium, high, critical",
    "threat_indicators": ["list of suspicious indicators in user agent or patterns"],
    "recommended_actions": ["list of recommended security actions"],
    "reasoning": "detailed explanation of the analysis"
}}

Look for indicators such as:
1. Automated tool signatures (curl, python-requests, etc.)
2. Outdated or suspicious browser versions
3. Inconsistent user agent components
4. Known attack tool patterns
5. Request timing and frequency anomalies
6. Geographic inconsistencies with user agent claims

Consider both the user agent string structure and the associated request behavior patterns.
"""
        
        return prompt
    
    async def _call_ai_service(self, prompt: str) -> Dict[str, Any]:
        """Call the AI service with the given prompt."""
        try:
            if not self.api_key:
                raise ValueError("AI service API key not configured")
            
            # Prepare request payload for Gemini API
            payload = {
                "contents": [{
                    "parts": [{
                        "text": prompt
                    }]
                }],
                "generationConfig": {
                    "temperature": 0.1,  # Low temperature for consistent analysis
                    "topK": 1,
                    "topP": 0.8,
                    "maxOutputTokens": 2048,
                }
            }
            
            headers = {
                "Content-Type": "application/json",
                "x-goog-api-key": self.api_key
            }
            
            # Make API call
            response = await self.client.post(
                self.api_endpoint,
                json=payload,
                headers=headers
            )
            
            if response.status_code != 200:
                logger.error(f"AI service API error: {response.status_code} - {response.text}")
                raise httpx.HTTPStatusError(
                    f"AI service returned {response.status_code}",
                    request=response.request,
                    response=response
                )
            
            result = response.json()
            
            # Extract text from Gemini response format
            if "candidates" in result and len(result["candidates"]) > 0:
                content = result["candidates"][0].get("content", {})
                parts = content.get("parts", [])
                if parts and "text" in parts[0]:
                    return {"text": parts[0]["text"]}
            
            raise ValueError("Unexpected AI service response format")
            
        except Exception as e:
            logger.error(f"Error calling AI service: {e}")
            raise
    
    def _parse_ai_response(self, ai_response: Dict[str, Any]) -> AIThreatAnalysis:
        """Parse AI service response into threat analysis."""
        try:
            response_text = ai_response.get("text", "")
            
            # Extract JSON from response (handle potential markdown formatting)
            json_start = response_text.find("{")
            json_end = response_text.rfind("}") + 1
            
            if json_start == -1 or json_end == 0:
                raise ValueError("No JSON found in AI response")
            
            json_text = response_text[json_start:json_end]
            parsed_response = json.loads(json_text)
            
            # Map threat category
            threat_category_str = parsed_response.get("threat_category", "unknown").lower()
            threat_category = ThreatCategory.UNKNOWN
            
            for category in ThreatCategory:
                if category.value == threat_category_str:
                    threat_category = category
                    break
            
            # Create analysis object
            analysis = AIThreatAnalysis(
                threat_category=threat_category,
                confidence_score=float(parsed_response.get("confidence_score", 0.0)),
                risk_level=parsed_response.get("risk_level", "low"),
                threat_indicators=parsed_response.get("threat_indicators", []),
                recommended_actions=parsed_response.get("recommended_actions", []),
                reasoning=parsed_response.get("reasoning", "AI analysis completed"),
                analysis_timestamp=datetime.utcnow()
            )
            
            return analysis
            
        except Exception as e:
            logger.error(f"Error parsing AI response: {e}")
            return self._create_fallback_analysis()
    
    def _parse_recommendations_response(self, ai_response: Dict[str, Any]) -> List[str]:
        """Parse AI recommendations response."""
        try:
            response_text = ai_response.get("text", "")
            
            # Extract JSON from response
            json_start = response_text.find("{")
            json_end = response_text.rfind("}") + 1
            
            if json_start == -1 or json_end == 0:
                raise ValueError("No JSON found in AI response")
            
            json_text = response_text[json_start:json_end]
            parsed_response = json.loads(json_text)
            
            # Combine all recommendation categories
            recommendations = []
            for category in ["immediate_actions", "short_term_actions", "long_term_improvements", 
                           "monitoring_enhancements", "user_communications"]:
                if category in parsed_response:
                    recommendations.extend(parsed_response[category])
            
            return recommendations
            
        except Exception as e:
            logger.error(f"Error parsing AI recommendations: {e}")
            return ["ai_analysis_error", "manual_review_required"]
    
    def _create_cache_key(self, pattern: BehavioralPattern) -> str:
        """Create cache key for behavioral pattern."""
        key_data = f"{pattern.ip_address}_{pattern.user_id}_{pattern.login_attempts}_{pattern.failed_attempts}"
        return hashlib.md5(key_data.encode()).hexdigest()
    
    def _create_fallback_analysis(self, pattern: Optional[BehavioralPattern] = None) -> AIThreatAnalysis:
        """Create fallback analysis when AI service fails."""
        
        # Basic rule-based analysis as fallback
        threat_category = ThreatCategory.UNKNOWN
        confidence_score = 0.5
        risk_level = "medium"
        threat_indicators = ["ai_service_unavailable"]
        recommended_actions = ["manual_review_required", "monitor_closely"]
        reasoning = "AI service unavailable, using fallback analysis"
        
        if pattern:
            # Apply basic rules
            if pattern.failed_attempts > 20 and pattern.success_rate < 0.1:
                threat_category = ThreatCategory.CREDENTIAL_STUFFING
                risk_level = "high"
                confidence_score = 0.7
                threat_indicators.extend(["high_failure_rate", "high_volume_attempts"])
                recommended_actions.extend(["rate_limit_ip", "investigate_source"])
            
            elif pattern.failed_attempts > 10 and pattern.unique_user_agents == 1:
                threat_category = ThreatCategory.BRUTE_FORCE
                risk_level = "high"
                confidence_score = 0.6
                threat_indicators.extend(["repeated_failures", "single_user_agent"])
                recommended_actions.extend(["progressive_delay", "account_protection"])
        
        return AIThreatAnalysis(
            threat_category=threat_category,
            confidence_score=confidence_score,
            risk_level=risk_level,
            threat_indicators=threat_indicators,
            recommended_actions=recommended_actions,
            reasoning=reasoning,
            analysis_timestamp=datetime.utcnow()
        )
    
    def _get_fallback_recommendations(self, threat_analysis: AIThreatAnalysis) -> List[str]:
        """Get fallback recommendations when AI service fails."""
        
        base_recommendations = ["manual_security_review", "monitor_threat_indicators"]
        
        if threat_analysis.risk_level == "critical":
            base_recommendations.extend([
                "immediate_ip_block",
                "account_security_review",
                "security_team_notification"
            ])
        elif threat_analysis.risk_level == "high":
            base_recommendations.extend([
                "temporary_rate_limiting",
                "enhanced_monitoring",
                "user_notification"
            ])
        elif threat_analysis.risk_level == "medium":
            base_recommendations.extend([
                "increased_logging",
                "behavioral_monitoring"
            ])
        
        return base_recommendations
    
    async def close(self):
        """Close the HTTP client."""
        await self.client.aclose()


# Global instance for use across the application
ai_threat_intelligence = AIThreatIntelligenceService()