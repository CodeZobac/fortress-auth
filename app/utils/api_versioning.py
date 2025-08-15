"""
API versioning and backward compatibility system.

This module provides:
- Semantic versioning support for API endpoints
- Backward compatibility management
- Version negotiation and routing
- Deprecation warnings and migration paths
- Version-specific response formatting
"""

import re
from datetime import datetime, timedelta
from typing import Dict, Any, Optional, List, Callable, Union
from enum import Enum
from dataclasses import dataclass
from packaging import version

from fastapi import Request, Response, HTTPException, status
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field

from app.utils.logging import get_service_logger


class VersionStatus(Enum):
    """API version status enumeration."""
    CURRENT = "current"
    SUPPORTED = "supported"
    DEPRECATED = "deprecated"
    SUNSET = "sunset"


@dataclass
class APIVersion:
    """API version configuration."""
    version: str
    status: VersionStatus
    release_date: datetime
    deprecation_date: Optional[datetime] = None
    sunset_date: Optional[datetime] = None
    breaking_changes: List[str] = None
    migration_guide: Optional[str] = None
    
    def __post_init__(self):
        if self.breaking_changes is None:
            self.breaking_changes = []
    
    @property
    def is_deprecated(self) -> bool:
        """Check if version is deprecated."""
        return self.status in [VersionStatus.DEPRECATED, VersionStatus.SUNSET]
    
    @property
    def is_sunset(self) -> bool:
        """Check if version is sunset (no longer supported)."""
        return self.status == VersionStatus.SUNSET
    
    @property
    def days_until_sunset(self) -> Optional[int]:
        """Calculate days until sunset."""
        if self.sunset_date:
            delta = self.sunset_date - datetime.utcnow()
            return max(0, delta.days)
        return None


class APIVersionManager:
    """Manages API versioning and backward compatibility."""
    
    def __init__(self):
        self.logger = get_service_logger("api_versioning")
        
        # Define supported API versions
        self.versions = {
            "1.0": APIVersion(
                version="1.0",
                status=VersionStatus.CURRENT,
                release_date=datetime(2024, 1, 1),
                breaking_changes=[],
                migration_guide="https://docs.example.com/api/v1.0/migration"
            ),
            "0.9": APIVersion(
                version="0.9",
                status=VersionStatus.DEPRECATED,
                release_date=datetime(2023, 10, 1),
                deprecation_date=datetime(2024, 1, 1),
                sunset_date=datetime(2024, 6, 1),
                breaking_changes=[
                    "Changed error response format",
                    "Removed deprecated fields from user profile",
                    "Updated authentication token format"
                ],
                migration_guide="https://docs.example.com/api/v0.9/migration"
            )
        }
        
        # Default version
        self.default_version = "1.0"
        
        # Version header names
        self.version_headers = [
            "API-Version",
            "X-API-Version",
            "Accept-Version"
        ]
        
        # Version URL patterns
        self.version_patterns = [
            re.compile(r"/api/v(\d+(?:\.\d+)?)/"),
            re.compile(r"/v(\d+(?:\.\d+)?)/")
        ]
    
    def extract_version_from_request(self, request: Request) -> str:
        """Extract API version from request headers or URL."""
        
        # Try to extract from headers first
        for header_name in self.version_headers:
            version_header = request.headers.get(header_name)
            if version_header:
                if self.is_valid_version(version_header):
                    return version_header
                else:
                    self.logger.warning(f"Invalid version in header {header_name}: {version_header}")
        
        # Try to extract from URL path
        path = request.url.path
        for pattern in self.version_patterns:
            match = pattern.search(path)
            if match:
                url_version = match.group(1)
                if self.is_valid_version(url_version):
                    return url_version
                else:
                    self.logger.warning(f"Invalid version in URL: {url_version}")
        
        # Return default version
        return self.default_version
    
    def is_valid_version(self, version_str: str) -> bool:
        """Check if version string is valid and supported."""
        try:
            # Normalize version string
            normalized = self.normalize_version(version_str)
            return normalized in self.versions
        except Exception:
            return False
    
    def normalize_version(self, version_str: str) -> str:
        """Normalize version string to standard format."""
        # Remove 'v' prefix if present
        if version_str.startswith('v'):
            version_str = version_str[1:]
        
        # Parse and normalize using packaging.version
        try:
            parsed = version.parse(version_str)
            # Convert back to string in standard format
            return str(parsed)
        except Exception:
            raise ValueError(f"Invalid version format: {version_str}")
    
    def get_version_info(self, version_str: str) -> Optional[APIVersion]:
        """Get version information."""
        normalized = self.normalize_version(version_str)
        return self.versions.get(normalized)
    
    def check_version_compatibility(self, requested_version: str) -> Dict[str, Any]:
        """Check version compatibility and return status."""
        
        try:
            normalized = self.normalize_version(requested_version)
            version_info = self.versions.get(normalized)
            
            if not version_info:
                return {
                    "compatible": False,
                    "status": "unsupported",
                    "message": f"API version {requested_version} is not supported",
                    "supported_versions": list(self.versions.keys()),
                    "current_version": self.default_version
                }
            
            if version_info.is_sunset:
                return {
                    "compatible": False,
                    "status": "sunset",
                    "message": f"API version {requested_version} is no longer supported",
                    "sunset_date": version_info.sunset_date.isoformat() if version_info.sunset_date else None,
                    "migration_guide": version_info.migration_guide,
                    "current_version": self.default_version
                }
            
            compatibility_info = {
                "compatible": True,
                "status": version_info.status.value,
                "version": normalized,
                "message": "Version is supported"
            }
            
            if version_info.is_deprecated:
                compatibility_info.update({
                    "deprecated": True,
                    "deprecation_date": version_info.deprecation_date.isoformat() if version_info.deprecation_date else None,
                    "sunset_date": version_info.sunset_date.isoformat() if version_info.sunset_date else None,
                    "days_until_sunset": version_info.days_until_sunset,
                    "migration_guide": version_info.migration_guide,
                    "breaking_changes": version_info.breaking_changes
                })
            
            return compatibility_info
            
        except ValueError as e:
            return {
                "compatible": False,
                "status": "invalid",
                "message": str(e),
                "supported_versions": list(self.versions.keys()),
                "current_version": self.default_version
            }
    
    def add_version_headers(self, response: Response, requested_version: str):
        """Add version-related headers to response."""
        
        compatibility = self.check_version_compatibility(requested_version)
        
        # Add standard version headers
        response.headers["API-Version"] = requested_version
        response.headers["API-Version-Status"] = compatibility.get("status", "unknown")
        response.headers["API-Supported-Versions"] = ",".join(self.versions.keys())
        response.headers["API-Current-Version"] = self.default_version
        
        # Add deprecation warnings
        if compatibility.get("deprecated"):
            response.headers["Deprecation"] = "true"
            
            if compatibility.get("sunset_date"):
                response.headers["Sunset"] = compatibility["sunset_date"]
            
            if compatibility.get("migration_guide"):
                response.headers["Link"] = f'<{compatibility["migration_guide"]}>; rel="migration-guide"'
        
        # Add warning header for deprecated versions
        if compatibility.get("deprecated"):
            days_until_sunset = compatibility.get("days_until_sunset")
            if days_until_sunset is not None:
                warning_msg = f'299 - "API version {requested_version} is deprecated and will be sunset in {days_until_sunset} days"'
                response.headers["Warning"] = warning_msg


class VersionedResponse(BaseModel):
    """Base response model with version information."""
    
    api_version: str = Field(..., description="API version used for this response")
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="Response timestamp")
    
    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class VersionCompatibilityResponse(BaseModel):
    """Response model for version compatibility checks."""
    
    compatible: bool = Field(..., description="Whether the requested version is compatible")
    status: str = Field(..., description="Version status")
    version: Optional[str] = Field(None, description="Normalized version string")
    message: str = Field(..., description="Compatibility message")
    deprecated: Optional[bool] = Field(None, description="Whether version is deprecated")
    deprecation_date: Optional[str] = Field(None, description="Deprecation date")
    sunset_date: Optional[str] = Field(None, description="Sunset date")
    days_until_sunset: Optional[int] = Field(None, description="Days until sunset")
    migration_guide: Optional[str] = Field(None, description="Migration guide URL")
    breaking_changes: Optional[List[str]] = Field(None, description="List of breaking changes")
    supported_versions: Optional[List[str]] = Field(None, description="List of supported versions")
    current_version: Optional[str] = Field(None, description="Current API version")


def create_versioned_route(
    path: str,
    endpoint: Callable,
    methods: List[str],
    version_manager: APIVersionManager,
    **kwargs
) -> APIRoute:
    """Create a versioned API route with compatibility checking."""
    
    async def versioned_endpoint(request: Request, *args, **kwargs):
        """Wrapper endpoint that handles versioning."""
        
        # Extract version from request
        requested_version = version_manager.extract_version_from_request(request)
        
        # Check compatibility
        compatibility = version_manager.check_version_compatibility(requested_version)
        
        if not compatibility["compatible"]:
            if compatibility["status"] == "sunset":
                raise HTTPException(
                    status_code=status.HTTP_410_GONE,
                    detail={
                        "error": "API version no longer supported",
                        "version": requested_version,
                        "status": compatibility["status"],
                        "message": compatibility["message"],
                        "migration_guide": compatibility.get("migration_guide"),
                        "current_version": compatibility["current_version"]
                    }
                )
            else:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={
                        "error": "Unsupported API version",
                        "version": requested_version,
                        "message": compatibility["message"],
                        "supported_versions": compatibility.get("supported_versions"),
                        "current_version": compatibility["current_version"]
                    }
                )
        
        # Store version info in request state
        request.state.api_version = requested_version
        request.state.version_compatibility = compatibility
        
        # Call the actual endpoint
        response = await endpoint(request, *args, **kwargs)
        
        # Add version headers to response
        if hasattr(response, 'headers'):
            version_manager.add_version_headers(response, requested_version)
        
        return response
    
    return APIRoute(
        path=path,
        endpoint=versioned_endpoint,
        methods=methods,
        **kwargs
    )


# Global version manager instance
version_manager = APIVersionManager()


def get_api_version(request: Request) -> str:
    """Get API version from request state or extract from request."""
    if hasattr(request.state, 'api_version'):
        return request.state.api_version
    return version_manager.extract_version_from_request(request)


def get_version_compatibility(request: Request) -> Dict[str, Any]:
    """Get version compatibility info from request state."""
    if hasattr(request.state, 'version_compatibility'):
        return request.state.version_compatibility
    
    api_version = get_api_version(request)
    return version_manager.check_version_compatibility(api_version)


def add_version_info_to_response(response_data: Dict[str, Any], request: Request) -> Dict[str, Any]:
    """Add version information to response data."""
    api_version = get_api_version(request)
    compatibility = get_version_compatibility(request)
    
    # Add version metadata
    response_data["_meta"] = {
        "api_version": api_version,
        "version_status": compatibility.get("status"),
        "timestamp": datetime.utcnow().isoformat()
    }
    
    # Add deprecation warnings if applicable
    if compatibility.get("deprecated"):
        response_data["_meta"]["deprecated"] = True
        response_data["_meta"]["deprecation_info"] = {
            "deprecation_date": compatibility.get("deprecation_date"),
            "sunset_date": compatibility.get("sunset_date"),
            "days_until_sunset": compatibility.get("days_until_sunset"),
            "migration_guide": compatibility.get("migration_guide"),
            "breaking_changes": compatibility.get("breaking_changes")
        }
    
    return response_data