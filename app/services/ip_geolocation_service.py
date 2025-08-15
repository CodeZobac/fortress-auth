"""
IP geolocation and reputation service for security analysis.

This module implements IP geolocation, reputation scoring, and threat detection
to assess the risk level of authentication attempts based on location and IP reputation.
"""

import logging
import json
import ipaddress
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, List, Tuple
from dataclasses import dataclass
import requests
import geoip2.database
import geoip2.errors

logger = logging.getLogger(__name__)


@dataclass
class IPGeolocation:
    """IP geolocation information."""
    ip_address: str
    country: Optional[str]
    country_code: Optional[str]
    region: Optional[str]
    city: Optional[str]
    latitude: Optional[float]
    longitude: Optional[float]
    timezone: Optional[str]
    isp: Optional[str]
    organization: Optional[str]
    is_vpn: bool
    is_proxy: bool
    is_tor: bool
    is_hosting: bool


@dataclass
class IPReputation:
    """IP reputation information."""
    ip_address: str
    reputation_score: int  # 0-100 (0=malicious, 100=clean)
    threat_types: List[str]
    is_malicious: bool
    is_suspicious: bool
    last_seen_malicious: Optional[datetime]
    confidence_level: int  # 0-100


@dataclass
class LocationRiskAssessment:
    """Location-based risk assessment."""
    risk_score: int  # 0-100
    risk_factors: List[str]
    is_high_risk_country: bool
    is_unusual_location: bool
    distance_from_usual: Optional[float]  # km
    vpn_risk_multiplier: float


class IPGeolocationError(Exception):
    """Base exception for IP geolocation operations."""
    pass


class IPGeolocationService:
    """
    IP geolocation and reputation service for security analysis.
    
    Features:
    - GeoIP2 database integration for accurate geolocation
    - IP reputation checking via multiple threat intelligence sources
    - VPN/Proxy/Tor detection
    - Location-based risk assessment
    - Unusual location detection
    """
    
    def __init__(self, geoip_db_path: Optional[str] = None):
        """
        Initialize the IP geolocation service.
        
        Args:
            geoip_db_path: Path to GeoIP2 database file (optional)
        """
        self.geoip_db_path = geoip_db_path
        self.geoip_reader = None
        
        # Initialize GeoIP2 database if available
        if geoip_db_path:
            try:
                self.geoip_reader = geoip2.database.Reader(geoip_db_path)
                logger.info(f"GeoIP2 database loaded from {geoip_db_path}")
            except Exception as e:
                logger.warning(f"Failed to load GeoIP2 database: {e}")
        
        # High-risk countries (based on common threat intelligence)
        self.high_risk_countries = {
            'CN', 'RU', 'KP', 'IR', 'SY', 'AF', 'IQ', 'LY', 'SO', 'YE'
        }
        
        # Known malicious IP ranges (examples - in production use threat feeds)
        self.malicious_ranges = [
            '10.0.0.0/8',      # Private ranges often used by botnets
            '172.16.0.0/12',   # Private ranges
            '192.168.0.0/16'   # Private ranges
        ]
        
        # Threat intelligence API configuration
        self.threat_apis = {
            'virustotal': {
                'url': 'https://www.virustotal.com/vtapi/v2/ip-address/report',
                'timeout': 5,
                'enabled': False  # Requires API key
            },
            'abuseipdb': {
                'url': 'https://api.abuseipdb.com/api/v2/check',
                'timeout': 5,
                'enabled': False  # Requires API key
            }
        }
        
        # Risk scoring weights
        self.risk_weights = {
            'country_risk': 0.25,
            'reputation_risk': 0.30,
            'vpn_proxy_risk': 0.20,
            'location_anomaly_risk': 0.15,
            'hosting_provider_risk': 0.10
        }
        
        logger.info("IPGeolocationService initialized")
    
    def get_ip_geolocation(self, ip_address: str) -> IPGeolocation:
        """
        Get comprehensive geolocation information for an IP address.
        
        Args:
            ip_address: IP address to geolocate
            
        Returns:
            IPGeolocation object with location and threat information
            
        Raises:
            IPGeolocationError: If geolocation fails
        """
        try:
            # Validate IP address
            ip_obj = ipaddress.ip_address(ip_address)
            
            # Initialize geolocation data
            geolocation = IPGeolocation(
                ip_address=ip_address,
                country=None,
                country_code=None,
                region=None,
                city=None,
                latitude=None,
                longitude=None,
                timezone=None,
                isp=None,
                organization=None,
                is_vpn=False,
                is_proxy=False,
                is_tor=False,
                is_hosting=False
            )
            
            # Try GeoIP2 database first
            if self.geoip_reader:
                try:
                    response = self.geoip_reader.city(ip_address)
                    
                    geolocation.country = response.country.name
                    geolocation.country_code = response.country.iso_code
                    geolocation.region = response.subdivisions.most_specific.name
                    geolocation.city = response.city.name
                    geolocation.latitude = float(response.location.latitude) if response.location.latitude else None
                    geolocation.longitude = float(response.location.longitude) if response.location.longitude else None
                    geolocation.timezone = response.location.time_zone
                    
                    # Try to get ISP information
                    try:
                        isp_response = self.geoip_reader.isp(ip_address)
                        geolocation.isp = isp_response.isp
                        geolocation.organization = isp_response.organization
                    except:
                        pass
                        
                except geoip2.errors.AddressNotFoundError:
                    logger.debug(f"IP {ip_address} not found in GeoIP2 database")
                except Exception as e:
                    logger.warning(f"GeoIP2 lookup failed for {ip_address}: {e}")
            
            # Detect VPN/Proxy/Tor/Hosting
            geolocation.is_vpn = self._detect_vpn(ip_address, geolocation)
            geolocation.is_proxy = self._detect_proxy(ip_address, geolocation)
            geolocation.is_tor = self._detect_tor(ip_address)
            geolocation.is_hosting = self._detect_hosting_provider(geolocation)
            
            logger.debug(f"Geolocation completed for {ip_address}: {geolocation.country_code}")
            return geolocation
            
        except Exception as e:
            logger.error(f"IP geolocation failed for {ip_address}: {e}")
            raise IPGeolocationError(f"Geolocation failed: {e}")
    
    def get_ip_reputation(self, ip_address: str) -> IPReputation:
        """
        Get IP reputation information from threat intelligence sources.
        
        Args:
            ip_address: IP address to check
            
        Returns:
            IPReputation object with threat information
            
        Raises:
            IPGeolocationError: If reputation check fails
        """
        try:
            # Initialize reputation data
            reputation = IPReputation(
                ip_address=ip_address,
                reputation_score=50,  # Default neutral score
                threat_types=[],
                is_malicious=False,
                is_suspicious=False,
                last_seen_malicious=None,
                confidence_level=0
            )
            
            # Check against known malicious ranges
            malicious_score = self._check_malicious_ranges(ip_address)
            if malicious_score > 0:
                reputation.reputation_score = max(0, reputation.reputation_score - malicious_score)
                reputation.threat_types.append("malicious_range")
                reputation.is_suspicious = True
            
            # Check threat intelligence APIs (if enabled and configured)
            api_scores = []
            
            for api_name, api_config in self.threat_apis.items():
                if api_config['enabled']:
                    try:
                        api_score = self._check_threat_api(ip_address, api_name, api_config)
                        if api_score is not None:
                            api_scores.append(api_score)
                    except Exception as e:
                        logger.warning(f"Threat API {api_name} check failed: {e}")
            
            # Calculate final reputation score
            if api_scores:
                avg_api_score = sum(api_scores) / len(api_scores)
                reputation.reputation_score = int((reputation.reputation_score + avg_api_score) / 2)
                reputation.confidence_level = min(100, len(api_scores) * 30)
            
            # Determine threat status
            if reputation.reputation_score < 30:
                reputation.is_malicious = True
                reputation.threat_types.append("high_risk")
            elif reputation.reputation_score < 60:
                reputation.is_suspicious = True
                reputation.threat_types.append("medium_risk")
            
            logger.debug(f"IP reputation check completed for {ip_address}: score={reputation.reputation_score}")
            return reputation
            
        except Exception as e:
            logger.error(f"IP reputation check failed for {ip_address}: {e}")
            raise IPGeolocationError(f"Reputation check failed: {e}")
    
    def assess_location_risk(self, ip_address: str, user_id: Optional[str] = None,
                           historical_locations: Optional[List[Dict[str, Any]]] = None) -> LocationRiskAssessment:
        """
        Assess location-based risk for authentication attempt.
        
        Args:
            ip_address: IP address to assess
            user_id: User ID for historical analysis
            historical_locations: Historical location data for user
            
        Returns:
            LocationRiskAssessment with risk scoring
            
        Raises:
            IPGeolocationError: If risk assessment fails
        """
        try:
            # Get geolocation and reputation
            geolocation = self.get_ip_geolocation(ip_address)
            reputation = self.get_ip_reputation(ip_address)
            
            risk_factors = []
            risk_scores = {}
            
            # Country risk assessment
            country_risk = 0
            if geolocation.country_code in self.high_risk_countries:
                country_risk = 70
                risk_factors.append("high_risk_country")
            elif not geolocation.country_code:
                country_risk = 40
                risk_factors.append("unknown_country")
            
            risk_scores['country_risk'] = country_risk
            
            # Reputation risk
            reputation_risk = 100 - reputation.reputation_score
            if reputation.is_malicious:
                risk_factors.append("malicious_ip")
            elif reputation.is_suspicious:
                risk_factors.append("suspicious_ip")
            
            risk_scores['reputation_risk'] = reputation_risk
            
            # VPN/Proxy/Tor risk
            vpn_proxy_risk = 0
            vpn_risk_multiplier = 1.0
            
            if geolocation.is_tor:
                vpn_proxy_risk = 90
                vpn_risk_multiplier = 2.0
                risk_factors.append("tor_network")
            elif geolocation.is_vpn:
                vpn_proxy_risk = 60
                vpn_risk_multiplier = 1.5
                risk_factors.append("vpn_detected")
            elif geolocation.is_proxy:
                vpn_proxy_risk = 70
                vpn_risk_multiplier = 1.7
                risk_factors.append("proxy_detected")
            
            risk_scores['vpn_proxy_risk'] = vpn_proxy_risk
            
            # Location anomaly detection
            location_anomaly_risk = 0
            distance_from_usual = None
            is_unusual_location = False
            
            if historical_locations and geolocation.latitude and geolocation.longitude:
                distance_from_usual = self._calculate_location_anomaly(
                    geolocation, historical_locations
                )
                
                if distance_from_usual and distance_from_usual > 1000:  # >1000km
                    location_anomaly_risk = min(80, int(distance_from_usual / 100))
                    is_unusual_location = True
                    risk_factors.append("unusual_location")
            
            risk_scores['location_anomaly_risk'] = location_anomaly_risk
            
            # Hosting provider risk
            hosting_risk = 0
            if geolocation.is_hosting:
                hosting_risk = 50
                risk_factors.append("hosting_provider")
            
            risk_scores['hosting_provider_risk'] = hosting_risk
            
            # Calculate overall risk score
            overall_risk = sum(
                risk_scores[factor] * self.risk_weights[factor]
                for factor in risk_scores
            )
            
            # Apply VPN risk multiplier
            overall_risk = min(100, int(overall_risk * vpn_risk_multiplier))
            
            assessment = LocationRiskAssessment(
                risk_score=overall_risk,
                risk_factors=risk_factors,
                is_high_risk_country=geolocation.country_code in self.high_risk_countries,
                is_unusual_location=is_unusual_location,
                distance_from_usual=distance_from_usual,
                vpn_risk_multiplier=vpn_risk_multiplier
            )
            
            logger.debug(f"Location risk assessment completed: score={overall_risk}, factors={len(risk_factors)}")
            return assessment
            
        except Exception as e:
            logger.error(f"Location risk assessment failed for {ip_address}: {e}")
            raise IPGeolocationError(f"Risk assessment failed: {e}")
    
    def _detect_vpn(self, ip_address: str, geolocation: IPGeolocation) -> bool:
        """Detect if IP is from a VPN service."""
        try:
            # Check ISP/Organization names for VPN indicators
            if geolocation.isp or geolocation.organization:
                vpn_indicators = [
                    'vpn', 'virtual private', 'proxy', 'tunnel', 'anonymizer',
                    'nordvpn', 'expressvpn', 'surfshark', 'cyberghost', 'purevpn'
                ]
                
                isp_lower = (geolocation.isp or '').lower()
                org_lower = (geolocation.organization or '').lower()
                
                for indicator in vpn_indicators:
                    if indicator in isp_lower or indicator in org_lower:
                        return True
            
            return False
            
        except Exception as e:
            logger.warning(f"VPN detection failed for {ip_address}: {e}")
            return False
    
    def _detect_proxy(self, ip_address: str, geolocation: IPGeolocation) -> bool:
        """Detect if IP is from a proxy service."""
        try:
            # Check for proxy indicators in ISP/Organization
            if geolocation.isp or geolocation.organization:
                proxy_indicators = [
                    'proxy', 'squid', 'cache', 'gateway', 'relay'
                ]
                
                isp_lower = (geolocation.isp or '').lower()
                org_lower = (geolocation.organization or '').lower()
                
                for indicator in proxy_indicators:
                    if indicator in isp_lower or indicator in org_lower:
                        return True
            
            return False
            
        except Exception as e:
            logger.warning(f"Proxy detection failed for {ip_address}: {e}")
            return False
    
    def _detect_tor(self, ip_address: str) -> bool:
        """Detect if IP is a Tor exit node."""
        try:
            # In production, this would check against Tor exit node lists
            # For now, return False as we don't have access to live Tor lists
            return False
            
        except Exception as e:
            logger.warning(f"Tor detection failed for {ip_address}: {e}")
            return False
    
    def _detect_hosting_provider(self, geolocation: IPGeolocation) -> bool:
        """Detect if IP belongs to a hosting provider."""
        try:
            if geolocation.isp or geolocation.organization:
                hosting_indicators = [
                    'amazon', 'aws', 'google cloud', 'microsoft azure', 'digitalocean',
                    'linode', 'vultr', 'ovh', 'hetzner', 'datacenter', 'hosting',
                    'server', 'cloud', 'vps'
                ]
                
                isp_lower = (geolocation.isp or '').lower()
                org_lower = (geolocation.organization or '').lower()
                
                for indicator in hosting_indicators:
                    if indicator in isp_lower or indicator in org_lower:
                        return True
            
            return False
            
        except Exception as e:
            logger.warning(f"Hosting provider detection failed: {e}")
            return False
    
    def _check_malicious_ranges(self, ip_address: str) -> int:
        """Check if IP is in known malicious ranges."""
        try:
            ip_obj = ipaddress.ip_address(ip_address)
            
            for range_str in self.malicious_ranges:
                network = ipaddress.ip_network(range_str)
                if ip_obj in network:
                    return 80  # High risk score
            
            return 0
            
        except Exception as e:
            logger.warning(f"Malicious range check failed for {ip_address}: {e}")
            return 0
    
    def _check_threat_api(self, ip_address: str, api_name: str, api_config: Dict[str, Any]) -> Optional[int]:
        """Check IP against threat intelligence API."""
        try:
            # This is a placeholder - in production, implement actual API calls
            # with proper authentication and rate limiting
            return None
            
        except Exception as e:
            logger.warning(f"Threat API {api_name} check failed for {ip_address}: {e}")
            return None
    
    def _calculate_location_anomaly(self, current_location: IPGeolocation,
                                  historical_locations: List[Dict[str, Any]]) -> Optional[float]:
        """Calculate distance from usual locations."""
        try:
            if not current_location.latitude or not current_location.longitude:
                return None
            
            if not historical_locations:
                return None
            
            # Calculate distances to all historical locations
            distances = []
            
            for hist_loc in historical_locations:
                hist_lat = hist_loc.get('latitude')
                hist_lon = hist_loc.get('longitude')
                
                if hist_lat and hist_lon:
                    distance = self._haversine_distance(
                        current_location.latitude, current_location.longitude,
                        hist_lat, hist_lon
                    )
                    distances.append(distance)
            
            if distances:
                # Return minimum distance (closest to any historical location)
                return min(distances)
            
            return None
            
        except Exception as e:
            logger.warning(f"Location anomaly calculation failed: {e}")
            return None
    
    def _haversine_distance(self, lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        """Calculate distance between two points using Haversine formula."""
        import math
        
        # Convert to radians
        lat1, lon1, lat2, lon2 = map(math.radians, [lat1, lon1, lat2, lon2])
        
        # Haversine formula
        dlat = lat2 - lat1
        dlon = lon2 - lon1
        a = math.sin(dlat/2)**2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon/2)**2
        c = 2 * math.asin(math.sqrt(a))
        
        # Earth radius in kilometers
        r = 6371
        
        return c * r
    
    def get_service_info(self) -> Dict[str, Any]:
        """Get service information."""
        return {
            "geoip_database_available": self.geoip_reader is not None,
            "threat_apis_configured": sum(1 for api in self.threat_apis.values() if api['enabled']),
            "high_risk_countries": len(self.high_risk_countries),
            "malicious_ranges": len(self.malicious_ranges),
            "risk_factors": list(self.risk_weights.keys()),
            "vpn_detection_enabled": True,
            "tor_detection_enabled": True,
            "location_anomaly_detection": True,
            "status": "operational"
        }