"""
Security Configuration Audit Trail and Change Management System

This module provides comprehensive audit trail management for security
configurations and policy changes with tamper-proof logging.
"""

import asyncio
import json
import hashlib
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Union
from dataclasses import dataclass, asdict
from enum import Enum
from pathlib import Path
import uuid
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

logger = logging.getLogger(__name__)


class AuditEventType(Enum):
    """Types of audit events"""
    CONFIG_CREATE = "config_create"
    CONFIG_UPDATE = "config_update"
    CONFIG_DELETE = "config_delete"
    CONFIG_ROLLBACK = "config_rollback"
    POLICY_CREATE = "policy_create"
    POLICY_UPDATE = "policy_update"
    POLICY_DELETE = "policy_delete"
    POLICY_EXECUTE = "policy_execute"
    VALIDATION_RUN = "validation_run"
    TEST_EXECUTION = "test_execution"
    ACCESS_GRANTED = "access_granted"
    ACCESS_DENIED = "access_denied"
    SYSTEM_START = "system_start"
    SYSTEM_STOP = "system_stop"


class AuditSeverity(Enum):
    """Audit event severity levels"""
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


@dataclass
class AuditEvent:
    """Audit event record"""
    id: str
    timestamp: datetime
    event_type: AuditEventType
    severity: AuditSeverity
    user_id: Optional[str]
    session_id: Optional[str]
    ip_address: Optional[str]
    user_agent: Optional[str]
    resource_type: str
    resource_id: str
    action: str
    details: Dict[str, Any]
    before_state: Optional[Dict[str, Any]] = None
    after_state: Optional[Dict[str, Any]] = None
    success: bool = True
    error_message: Optional[str] = None
    correlation_id: Optional[str] = None
    hash_chain: Optional[str] = None
    signature: Optional[str] = None


@dataclass
class ChangeRequest:
    """Configuration change request"""
    id: str
    timestamp: datetime
    requested_by: str
    resource_type: str
    resource_id: str
    change_type: str
    current_state: Dict[str, Any]
    proposed_state: Dict[str, Any]
    justification: str
    approval_required: bool = True
    approved: bool = False
    approved_by: Optional[str] = None
    approved_at: Optional[datetime] = None
    applied: bool = False
    applied_at: Optional[datetime] = None
    rejected: bool = False
    rejected_by: Optional[str] = None
    rejected_at: Optional[datetime] = None
    rejection_reason: Optional[str] = None


@dataclass
class ApprovalWorkflow:
    """Change approval workflow definition"""
    resource_type: str
    change_types: List[str]
    required_approvers: int
    approver_roles: List[str]
    auto_approve_conditions: List[Dict[str, Any]]
    escalation_hours: int = 24
    emergency_override: bool = False


class SecurityAuditManager:
    """
    Comprehensive audit trail and change management system
    """
    
    def __init__(self, audit_dir: str = "audit", enable_signing: bool = True):
        self.audit_dir = Path(audit_dir)
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        
        self._events: List[AuditEvent] = []
        self._change_requests: Dict[str, ChangeRequest] = {}
        self._approval_workflows: Dict[str, ApprovalWorkflow] = {}
        self._hash_chain: List[str] = []
        self._enable_signing = enable_signing
        
        # Initialize cryptographic components for tamper-proof logging
        if enable_signing:
            self._init_signing_keys()
        
        # Initialize approval workflows
        self._initialize_approval_workflows()
        
        # Load existing audit data
        self._load_audit_data()
    
    def _init_signing_keys(self):
        """Initialize cryptographic keys for audit log signing"""
        key_file = self.audit_dir / "audit_signing_key.pem"
        pub_key_file = self.audit_dir / "audit_signing_key.pub"
        
        if key_file.exists() and pub_key_file.exists():
            # Load existing keys
            with open(key_file, 'rb') as f:
                self._private_key = serialization.load_pem_private_key(
                    f.read(), password=None, backend=default_backend()
                )
            with open(pub_key_file, 'rb') as f:
                self._public_key = serialization.load_pem_public_key(
                    f.read(), backend=default_backend()
                )
        else:
            # Generate new keys
            self._private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
                backend=default_backend()
            )
            self._public_key = self._private_key.public_key()
            
            # Save keys
            with open(key_file, 'wb') as f:
                f.write(self._private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                ))
            
            with open(pub_key_file, 'wb') as f:
                f.write(self._public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                ))
            
            # Secure the private key file
            key_file.chmod(0o600)
    
    def _initialize_approval_workflows(self):
        """Initialize default approval workflows"""
        workflows = [
            ApprovalWorkflow(
                resource_type="password_policy",
                change_types=["update", "delete"],
                required_approvers=2,
                approver_roles=["security_admin", "system_admin"],
                auto_approve_conditions=[],
                escalation_hours=4,
                emergency_override=True
            ),
            ApprovalWorkflow(
                resource_type="rate_limiting",
                change_types=["update", "delete"],
                required_approvers=1,
                approver_roles=["security_admin"],
                auto_approve_conditions=[
                    {"field": "login_attempts", "operator": "increase_only"},
                    {"field": "lockout_minutes", "operator": "increase_only"}
                ],
                escalation_hours=8
            ),
            ApprovalWorkflow(
                resource_type="encryption",
                change_types=["update", "delete"],
                required_approvers=3,
                approver_roles=["security_admin", "system_admin", "compliance_officer"],
                auto_approve_conditions=[],
                escalation_hours=2,
                emergency_override=False
            ),
            ApprovalWorkflow(
                resource_type="policy_rule",
                change_types=["create", "update", "delete"],
                required_approvers=1,
                approver_roles=["security_admin"],
                auto_approve_conditions=[
                    {"field": "threat_level", "operator": "eq", "value": "low"}
                ],
                escalation_hours=12
            )
        ]
        
        for workflow in workflows:
            self._approval_workflows[workflow.resource_type] = workflow
    
    async def log_event(self, event_type: AuditEventType, severity: AuditSeverity,
                       resource_type: str, resource_id: str, action: str,
                       details: Dict[str, Any], user_id: Optional[str] = None,
                       session_id: Optional[str] = None, ip_address: Optional[str] = None,
                       user_agent: Optional[str] = None, before_state: Optional[Dict[str, Any]] = None,
                       after_state: Optional[Dict[str, Any]] = None, success: bool = True,
                       error_message: Optional[str] = None, correlation_id: Optional[str] = None) -> str:
        """
        Log an audit event with tamper-proof features
        
        Args:
            event_type: Type of audit event
            severity: Event severity level
            resource_type: Type of resource affected
            resource_id: ID of the resource
            action: Action performed
            details: Additional event details
            user_id: User who performed the action
            session_id: Session ID
            ip_address: IP address of the user
            user_agent: User agent string
            before_state: State before the change
            after_state: State after the change
            success: Whether the action was successful
            error_message: Error message if action failed
            correlation_id: Correlation ID for related events
            
        Returns:
            Event ID
        """
        event_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc)
        
        # Calculate hash chain
        hash_chain = self._calculate_hash_chain(event_id, timestamp, event_type, details)
        
        # Create audit event
        event = AuditEvent(
            id=event_id,
            timestamp=timestamp,
            event_type=event_type,
            severity=severity,
            user_id=user_id,
            session_id=session_id,
            ip_address=ip_address,
            user_agent=user_agent,
            resource_type=resource_type,
            resource_id=resource_id,
            action=action,
            details=details,
            before_state=before_state,
            after_state=after_state,
            success=success,
            error_message=error_message,
            correlation_id=correlation_id,
            hash_chain=hash_chain
        )
        
        # Sign the event if signing is enabled
        if self._enable_signing:
            event.signature = self._sign_event(event)
        
        # Store the event
        self._events.append(event)
        self._hash_chain.append(hash_chain)
        
        # Persist to storage
        await self._persist_event(event)
        
        # Log to system logger
        log_level = {
            AuditSeverity.INFO: logging.INFO,
            AuditSeverity.WARNING: logging.WARNING,
            AuditSeverity.ERROR: logging.ERROR,
            AuditSeverity.CRITICAL: logging.CRITICAL
        }.get(severity, logging.INFO)
        
        logger.log(log_level, f"AUDIT: {event_type.value} - {resource_type}:{resource_id} - {action}")
        
        return event_id
    
    def _calculate_hash_chain(self, event_id: str, timestamp: datetime, 
                             event_type: AuditEventType, details: Dict[str, Any]) -> str:
        """Calculate hash chain for tamper-proof logging"""
        # Get the previous hash
        previous_hash = self._hash_chain[-1] if self._hash_chain else "genesis"
        
        # Create hash input
        hash_input = f"{previous_hash}:{event_id}:{timestamp.isoformat()}:{event_type.value}:{json.dumps(details, sort_keys=True)}"
        
        # Calculate SHA-256 hash
        return hashlib.sha256(hash_input.encode()).hexdigest()
    
    def _sign_event(self, event: AuditEvent) -> str:
        """Sign an audit event for integrity verification"""
        if not self._enable_signing:
            return ""
        
        # Create signature payload
        payload = json.dumps(asdict(event), sort_keys=True, default=str).encode()
        
        # Sign with private key
        signature = self._private_key.sign(
            payload,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        return signature.hex()
    
    def verify_event_signature(self, event: AuditEvent) -> bool:
        """Verify an audit event signature"""
        if not self._enable_signing or not event.signature:
            return True  # No signature to verify
        
        try:
            # Recreate payload (excluding signature)
            event_copy = AuditEvent(**asdict(event))
            event_copy.signature = None
            payload = json.dumps(asdict(event_copy), sort_keys=True, default=str).encode()
            
            # Verify signature
            signature_bytes = bytes.fromhex(event.signature)
            self._public_key.verify(
                signature_bytes,
                payload,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
            
        except Exception as e:
            logger.error(f"Signature verification failed for event {event.id}: {e}")
            return False
    
    def verify_hash_chain(self) -> bool:
        """Verify the integrity of the hash chain"""
        if not self._events:
            return True
        
        # Recalculate hash chain
        recalculated_chain = []
        for i, event in enumerate(self._events):
            previous_hash = recalculated_chain[-1] if recalculated_chain else "genesis"
            hash_input = f"{previous_hash}:{event.id}:{event.timestamp.isoformat()}:{event.event_type.value}:{json.dumps(event.details, sort_keys=True)}"
            calculated_hash = hashlib.sha256(hash_input.encode()).hexdigest()
            recalculated_chain.append(calculated_hash)
            
            # Compare with stored hash
            if event.hash_chain != calculated_hash:
                logger.error(f"Hash chain integrity violation at event {event.id}")
                return False
        
        return True
    
    async def _persist_event(self, event: AuditEvent):
        """Persist audit event to storage"""
        # Create daily audit log file
        date_str = event.timestamp.strftime("%Y-%m-%d")
        audit_file = self.audit_dir / f"audit_{date_str}.jsonl"
        
        # Append event to file
        with open(audit_file, 'a') as f:
            event_data = asdict(event)
            # Convert datetime to ISO string
            event_data['timestamp'] = event.timestamp.isoformat()
            f.write(json.dumps(event_data, default=str) + '\n')
    
    async def create_change_request(self, resource_type: str, resource_id: str,
                                  change_type: str, current_state: Dict[str, Any],
                                  proposed_state: Dict[str, Any], justification: str,
                                  requested_by: str) -> str:
        """
        Create a change request for configuration modifications
        
        Args:
            resource_type: Type of resource to change
            resource_id: ID of the resource
            change_type: Type of change (create, update, delete)
            current_state: Current configuration state
            proposed_state: Proposed configuration state
            justification: Justification for the change
            requested_by: User requesting the change
            
        Returns:
            Change request ID
        """
        request_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc)
        
        # Check if approval is required
        workflow = self._approval_workflows.get(resource_type)
        approval_required = workflow is not None and change_type in workflow.change_types
        
        # Check auto-approval conditions
        auto_approved = False
        if workflow and approval_required:
            auto_approved = self._check_auto_approval(workflow, current_state, proposed_state)
        
        change_request = ChangeRequest(
            id=request_id,
            timestamp=timestamp,
            requested_by=requested_by,
            resource_type=resource_type,
            resource_id=resource_id,
            change_type=change_type,
            current_state=current_state,
            proposed_state=proposed_state,
            justification=justification,
            approval_required=approval_required,
            approved=auto_approved,
            approved_by=requested_by if auto_approved else None,
            approved_at=timestamp if auto_approved else None
        )
        
        self._change_requests[request_id] = change_request
        
        # Log the change request
        await self.log_event(
            event_type=AuditEventType.CONFIG_CREATE if change_type == "create" else AuditEventType.CONFIG_UPDATE,
            severity=AuditSeverity.INFO,
            resource_type=resource_type,
            resource_id=resource_id,
            action=f"change_request_{change_type}",
            details={
                "change_request_id": request_id,
                "justification": justification,
                "approval_required": approval_required,
                "auto_approved": auto_approved
            },
            user_id=requested_by,
            before_state=current_state,
            after_state=proposed_state
        )
        
        # Save change request
        await self._persist_change_request(change_request)
        
        return request_id
    
    def _check_auto_approval(self, workflow: ApprovalWorkflow, 
                           current_state: Dict[str, Any], 
                           proposed_state: Dict[str, Any]) -> bool:
        """Check if a change request meets auto-approval conditions"""
        for condition in workflow.auto_approve_conditions:
            field = condition.get("field")
            operator = condition.get("operator")
            value = condition.get("value")
            
            if field not in current_state or field not in proposed_state:
                continue
            
            current_value = current_state[field]
            proposed_value = proposed_state[field]
            
            if operator == "increase_only" and proposed_value <= current_value:
                return False
            elif operator == "decrease_only" and proposed_value >= current_value:
                return False
            elif operator == "eq" and proposed_value != value:
                return False
            elif operator == "ne" and proposed_value == value:
                return False
        
        return True
    
    async def approve_change_request(self, request_id: str, approved_by: str,
                                   comments: Optional[str] = None) -> bool:
        """
        Approve a change request
        
        Args:
            request_id: Change request ID
            approved_by: User approving the change
            comments: Optional approval comments
            
        Returns:
            True if approved successfully
        """
        if request_id not in self._change_requests:
            return False
        
        change_request = self._change_requests[request_id]
        
        if change_request.approved or change_request.rejected:
            return False
        
        change_request.approved = True
        change_request.approved_by = approved_by
        change_request.approved_at = datetime.now(timezone.utc)
        
        # Log approval
        await self.log_event(
            event_type=AuditEventType.CONFIG_UPDATE,
            severity=AuditSeverity.INFO,
            resource_type=change_request.resource_type,
            resource_id=change_request.resource_id,
            action="change_request_approved",
            details={
                "change_request_id": request_id,
                "approved_by": approved_by,
                "comments": comments
            },
            user_id=approved_by
        )
        
        # Update persisted change request
        await self._persist_change_request(change_request)
        
        return True
    
    async def reject_change_request(self, request_id: str, rejected_by: str,
                                  reason: str) -> bool:
        """
        Reject a change request
        
        Args:
            request_id: Change request ID
            rejected_by: User rejecting the change
            reason: Rejection reason
            
        Returns:
            True if rejected successfully
        """
        if request_id not in self._change_requests:
            return False
        
        change_request = self._change_requests[request_id]
        
        if change_request.approved or change_request.rejected:
            return False
        
        change_request.rejected = True
        change_request.rejected_by = rejected_by
        change_request.rejected_at = datetime.now(timezone.utc)
        change_request.rejection_reason = reason
        
        # Log rejection
        await self.log_event(
            event_type=AuditEventType.CONFIG_UPDATE,
            severity=AuditSeverity.WARNING,
            resource_type=change_request.resource_type,
            resource_id=change_request.resource_id,
            action="change_request_rejected",
            details={
                "change_request_id": request_id,
                "rejected_by": rejected_by,
                "reason": reason
            },
            user_id=rejected_by
        )
        
        # Update persisted change request
        await self._persist_change_request(change_request)
        
        return True
    
    async def apply_change_request(self, request_id: str, applied_by: str) -> bool:
        """
        Apply an approved change request
        
        Args:
            request_id: Change request ID
            applied_by: User applying the change
            
        Returns:
            True if applied successfully
        """
        if request_id not in self._change_requests:
            return False
        
        change_request = self._change_requests[request_id]
        
        if not change_request.approved or change_request.applied or change_request.rejected:
            return False
        
        change_request.applied = True
        change_request.applied_at = datetime.now(timezone.utc)
        
        # Log application
        await self.log_event(
            event_type=AuditEventType.CONFIG_UPDATE,
            severity=AuditSeverity.INFO,
            resource_type=change_request.resource_type,
            resource_id=change_request.resource_id,
            action="change_request_applied",
            details={
                "change_request_id": request_id,
                "applied_by": applied_by
            },
            user_id=applied_by,
            before_state=change_request.current_state,
            after_state=change_request.proposed_state
        )
        
        # Update persisted change request
        await self._persist_change_request(change_request)
        
        return True
    
    async def _persist_change_request(self, change_request: ChangeRequest):
        """Persist change request to storage"""
        request_file = self.audit_dir / f"change_request_{change_request.id}.json"
        
        request_data = asdict(change_request)
        # Convert datetime objects to ISO strings
        for key, value in request_data.items():
            if isinstance(value, datetime):
                request_data[key] = value.isoformat()
        
        with open(request_file, 'w') as f:
            json.dump(request_data, f, indent=2, default=str)
    
    def get_audit_events(self, start_date: Optional[datetime] = None,
                        end_date: Optional[datetime] = None,
                        event_types: Optional[List[AuditEventType]] = None,
                        resource_type: Optional[str] = None,
                        user_id: Optional[str] = None,
                        limit: int = 1000) -> List[AuditEvent]:
        """
        Query audit events with filters
        
        Args:
            start_date: Start date filter
            end_date: End date filter
            event_types: Event type filters
            resource_type: Resource type filter
            user_id: User ID filter
            limit: Maximum number of events to return
            
        Returns:
            List of matching audit events
        """
        filtered_events = self._events
        
        # Apply filters
        if start_date:
            filtered_events = [e for e in filtered_events if e.timestamp >= start_date]
        
        if end_date:
            filtered_events = [e for e in filtered_events if e.timestamp <= end_date]
        
        if event_types:
            filtered_events = [e for e in filtered_events if e.event_type in event_types]
        
        if resource_type:
            filtered_events = [e for e in filtered_events if e.resource_type == resource_type]
        
        if user_id:
            filtered_events = [e for e in filtered_events if e.user_id == user_id]
        
        # Sort by timestamp (newest first) and limit
        filtered_events.sort(key=lambda e: e.timestamp, reverse=True)
        return filtered_events[:limit]
    
    def get_change_requests(self, status: Optional[str] = None,
                           resource_type: Optional[str] = None,
                           requested_by: Optional[str] = None) -> List[ChangeRequest]:
        """
        Query change requests with filters
        
        Args:
            status: Status filter (pending, approved, rejected, applied)
            resource_type: Resource type filter
            requested_by: Requester filter
            
        Returns:
            List of matching change requests
        """
        requests = list(self._change_requests.values())
        
        # Apply status filter
        if status:
            if status == "pending":
                requests = [r for r in requests if not r.approved and not r.rejected]
            elif status == "approved":
                requests = [r for r in requests if r.approved and not r.applied]
            elif status == "rejected":
                requests = [r for r in requests if r.rejected]
            elif status == "applied":
                requests = [r for r in requests if r.applied]
        
        # Apply other filters
        if resource_type:
            requests = [r for r in requests if r.resource_type == resource_type]
        
        if requested_by:
            requests = [r for r in requests if r.requested_by == requested_by]
        
        # Sort by timestamp (newest first)
        requests.sort(key=lambda r: r.timestamp, reverse=True)
        return requests
    
    def generate_audit_report(self, start_date: datetime, end_date: datetime) -> Dict[str, Any]:
        """
        Generate comprehensive audit report
        
        Args:
            start_date: Report start date
            end_date: Report end date
            
        Returns:
            Audit report data
        """
        events = self.get_audit_events(start_date=start_date, end_date=end_date)
        
        report = {
            "report_period": {
                "start_date": start_date.isoformat(),
                "end_date": end_date.isoformat()
            },
            "summary": {
                "total_events": len(events),
                "events_by_type": {},
                "events_by_severity": {},
                "events_by_resource_type": {},
                "unique_users": set(),
                "unique_ips": set()
            },
            "security_incidents": [],
            "configuration_changes": [],
            "policy_executions": [],
            "integrity_status": {
                "hash_chain_valid": self.verify_hash_chain(),
                "signature_verification": "enabled" if self._enable_signing else "disabled"
            }
        }
        
        # Analyze events
        for event in events:
            # Count by type
            event_type = event.event_type.value
            if event_type not in report["summary"]["events_by_type"]:
                report["summary"]["events_by_type"][event_type] = 0
            report["summary"]["events_by_type"][event_type] += 1
            
            # Count by severity
            severity = event.severity.value
            if severity not in report["summary"]["events_by_severity"]:
                report["summary"]["events_by_severity"][severity] = 0
            report["summary"]["events_by_severity"][severity] += 1
            
            # Count by resource type
            if event.resource_type not in report["summary"]["events_by_resource_type"]:
                report["summary"]["events_by_resource_type"][event.resource_type] = 0
            report["summary"]["events_by_resource_type"][event.resource_type] += 1
            
            # Track unique users and IPs
            if event.user_id:
                report["summary"]["unique_users"].add(event.user_id)
            if event.ip_address:
                report["summary"]["unique_ips"].add(event.ip_address)
            
            # Categorize events
            if event.severity in [AuditSeverity.ERROR, AuditSeverity.CRITICAL]:
                report["security_incidents"].append(asdict(event))
            
            if event.event_type in [AuditEventType.CONFIG_UPDATE, AuditEventType.CONFIG_CREATE, AuditEventType.CONFIG_DELETE]:
                report["configuration_changes"].append(asdict(event))
            
            if event.event_type == AuditEventType.POLICY_EXECUTE:
                report["policy_executions"].append(asdict(event))
        
        # Convert sets to counts
        report["summary"]["unique_users"] = len(report["summary"]["unique_users"])
        report["summary"]["unique_ips"] = len(report["summary"]["unique_ips"])
        
        return report
    
    def _load_audit_data(self):
        """Load existing audit data from storage"""
        # Load audit events from daily log files
        for audit_file in self.audit_dir.glob("audit_*.jsonl"):
            try:
                with open(audit_file, 'r') as f:
                    for line in f:
                        if line.strip():
                            event_data = json.loads(line)
                            # Convert ISO string back to datetime
                            event_data['timestamp'] = datetime.fromisoformat(event_data['timestamp'])
                            # Convert string enums back to enum objects
                            event_data['event_type'] = AuditEventType(event_data['event_type'])
                            event_data['severity'] = AuditSeverity(event_data['severity'])
                            
                            event = AuditEvent(**event_data)
                            self._events.append(event)
                            if event.hash_chain:
                                self._hash_chain.append(event.hash_chain)
            except Exception as e:
                logger.error(f"Error loading audit file {audit_file}: {e}")
        
        # Load change requests
        for request_file in self.audit_dir.glob("change_request_*.json"):
            try:
                with open(request_file, 'r') as f:
                    request_data = json.load(f)
                    
                    # Convert ISO strings back to datetime
                    for key, value in request_data.items():
                        if key.endswith('_at') and value:
                            request_data[key] = datetime.fromisoformat(value)
                    
                    change_request = ChangeRequest(**request_data)
                    self._change_requests[change_request.id] = change_request
            except Exception as e:
                logger.error(f"Error loading change request file {request_file}: {e}")
        
        # Sort events by timestamp
        self._events.sort(key=lambda e: e.timestamp)


# Global instance
audit_manager = SecurityAuditManager()