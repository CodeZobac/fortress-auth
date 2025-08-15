# Cryptographic Key Management and Rotation Procedures

## Overview

This document outlines comprehensive procedures for cryptographic key management, rotation, and security practices for the custom authentication system. It covers key generation, storage, rotation, and emergency procedures.

## Key Management Architecture

### Key Hierarchy

```
Root Key (Hardware Security Module)
├── Master Encryption Key (MEK)
│   ├── Data Encryption Keys (DEK)
│   │   ├── Database Field Encryption Keys
│   │   ├── Session Token Encryption Keys
│   │   └── Audit Log Encryption Keys
│   └── Key Encryption Keys (KEK)
│       ├── Password Hash Salt Keys
│       └── Token Signing Keys
└── JWT Signing Keys
    ├── Primary RSA Key Pair (Active)
    ├── Secondary RSA Key Pair (Standby)
    └── Archived Key Pairs (Historical)
```

### Key Types and Specifications

#### 1. JWT Signing Keys (RS256)

- **Algorithm**: RSA with SHA-256
- **Key Size**: 2048-bit minimum (4096-bit recommended)
- **Format**: PKCS#8 (Private), X.509 (Public)
- **Rotation**: Every 90 days
- **Storage**: Hardware Security Module (HSM) or secure key vault

#### 2. Data Encryption Keys (AES-256-GCM)

- **Algorithm**: AES-256 in GCM mode
- **Key Size**: 256-bit
- **Format**: Raw binary
- **Rotation**: Every 180 days
- **Storage**: Encrypted with Key Encryption Key (KEK)

#### 3. Password Hash Salt Keys

- **Algorithm**: HMAC-SHA-256
- **Key Size**: 256-bit
- **Format**: Raw binary
- **Rotation**: Every 365 days
- **Storage**: Hardware Security Module (HSM)

#### 4. Session Token Encryption Keys

- **Algorithm**: AES-256-GCM
- **Key Size**: 256-bit
- **Format**: Raw binary
- **Rotation**: Every 30 days
- **Storage**: Encrypted in secure key vault

## Key Generation Procedures

### 1. JWT Signing Key Generation

#### Prerequisites

- Access to Hardware Security Module (HSM) or secure key generation environment
- Proper authentication and authorization
- Secure random number generator validation

#### Generation Process

```bash
# Generate RSA key pair using OpenSSL with secure random source
openssl genpkey -algorithm RSA -pkcs8 -out jwt_private_key.pem \
    -pkeyopt rsa_keygen_bits:4096 \
    -pkeyopt rsa_keygen_pubexp:65537

# Extract public key
openssl pkey -in jwt_private_key.pem -pubout -out jwt_public_key.pem

# Generate key ID (kid) for JWT header
python3 -c "
import hashlib
import base64
with open('jwt_public_key.pem', 'rb') as f:
    key_data = f.read()
key_id = base64.urlsafe_b64encode(hashlib.sha256(key_data).digest()[:16]).decode().rstrip('=')
print(f'Key ID: {key_id}')
"
```

#### Validation

```bash
# Validate key pair
openssl pkey -in jwt_private_key.pem -check

# Test signing and verification
python3 -c "
import jwt
import json
from cryptography.hazmat.primitives import serialization

# Load keys
with open('jwt_private_key.pem', 'rb') as f:
    private_key = serialization.load_pem_private_key(f.read(), password=None)

with open('jwt_public_key.pem', 'rb') as f:
    public_key = serialization.load_pem_public_key(f.read())

# Test token
payload = {'test': 'validation', 'exp': 1234567890}
token = jwt.encode(payload, private_key, algorithm='RS256')
decoded = jwt.decode(token, public_key, algorithms=['RS256'])
print('Key validation successful:', decoded)
"
```

### 2. Data Encryption Key Generation

#### Generation Process

```python
# Generate AES-256 key using cryptographically secure random generator
import secrets
import base64
from cryptography.fernet import Fernet

def generate_aes_key():
    """Generate a cryptographically secure AES-256 key."""
    key = secrets.token_bytes(32)  # 256 bits
    return base64.urlsafe_b64encode(key)

def generate_fernet_key():
    """Generate a Fernet-compatible key for symmetric encryption."""
    return Fernet.generate_key()

# Generate and validate key
aes_key = generate_aes_key()
fernet_key = generate_fernet_key()

print(f"AES-256 Key: {aes_key.decode()}")
print(f"Fernet Key: {fernet_key.decode()}")

# Validate key by performing encryption/decryption test
f = Fernet(fernet_key)
test_data = b"Key validation test"
encrypted = f.encrypt(test_data)
decrypted = f.decrypt(encrypted)
assert test_data == decrypted
print("Key validation successful")
```

### 3. Salt Key Generation for Password Hashing

```python
import secrets
import hashlib
import hmac

def generate_salt_key():
    """Generate a cryptographically secure salt key for password hashing."""
    return secrets.token_bytes(32)  # 256 bits

def generate_per_user_salt(salt_key, user_id):
    """Generate a deterministic but unique salt for each user."""
    return hmac.new(salt_key, user_id.encode(), hashlib.sha256).digest()

# Generate master salt key
master_salt_key = generate_salt_key()
print(f"Master Salt Key: {master_salt_key.hex()}")

# Test salt generation
test_user_id = "test-user-123"
user_salt = generate_per_user_salt(master_salt_key, test_user_id)
print(f"User Salt: {user_salt.hex()}")
```

## Key Storage Procedures

### 1. Hardware Security Module (HSM) Storage

#### Configuration

```yaml
# HSM Configuration (example for AWS CloudHSM)
hsm_config:
  cluster_id: "cluster-abc123def456"
  region: "us-west-2"
  key_spec: "RSA_2048"
  key_usage: "SIGN_VERIFY"
  origin: "AWS_CLOUDHSM"

  # Key policies
  key_policy:
    - effect: "Allow"
      principal: "arn:aws:iam::account:role/AuthServiceRole"
      actions:
        - "cloudhsm:Sign"
        - "cloudhsm:Verify"
        - "cloudhsm:GetPublicKey"
    - effect: "Deny"
      principal: "*"
      actions:
        - "cloudhsm:DeleteKey"
        - "cloudhsm:ExportKey"
```

#### Storage Process

```python
import boto3
from cryptography.hazmat.primitives import serialization

def store_key_in_hsm(key_data, key_label, key_type="RSA"):
    """Store cryptographic key in Hardware Security Module."""

    # Initialize HSM client
    hsm_client = boto3.client('cloudhsmv2')

    # Import key to HSM
    response = hsm_client.create_key(
        ClusterId='cluster-abc123def456',
        KeySpec=key_type,
        KeyUsage='SIGN_VERIFY',
        KeyMaterial=key_data,
        KeyLabel=key_label,
        Tags=[
            {
                'Key': 'Purpose',
                'Value': 'JWT-Signing'
            },
            {
                'Key': 'Environment',
                'Value': 'Production'
            },
            {
                'Key': 'CreatedBy',
                'Value': 'AuthSystem'
            }
        ]
    )

    return response['KeyId']
```

### 2. Secure Key Vault Storage

#### Configuration

```yaml
# HashiCorp Vault Configuration
vault_config:
  address: "https://vault.company.com:8200"
  auth_method: "kubernetes"
  mount_path: "auth-system"

  # Key-Value store configuration
  kv_config:
    version: 2
    max_versions: 10
    delete_version_after: "30d"

  # Transit engine for encryption
  transit_config:
    mount_path: "transit"
    key_type: "aes256-gcm96"
    exportable: false
    allow_plaintext_backup: false
```

#### Storage Process

```python
import hvac
import json
from datetime import datetime

def store_key_in_vault(key_data, key_path, metadata=None):
    """Store cryptographic key in HashiCorp Vault."""

    # Initialize Vault client
    client = hvac.Client(url='https://vault.company.com:8200')

    # Authenticate using Kubernetes service account
    with open('/var/run/secrets/kubernetes.io/serviceaccount/token', 'r') as f:
        jwt_token = f.read()

    client.auth.kubernetes.login(
        role='auth-service',
        jwt=jwt_token
    )

    # Prepare key data with metadata
    key_record = {
        'key_data': key_data,
        'created_at': datetime.utcnow().isoformat(),
        'key_type': metadata.get('type', 'unknown'),
        'algorithm': metadata.get('algorithm', 'unknown'),
        'purpose': metadata.get('purpose', 'unknown'),
        'rotation_schedule': metadata.get('rotation_schedule', 'unknown')
    }

    # Store key in KV store
    response = client.secrets.kv.v2.create_or_update_secret(
        path=key_path,
        secret=key_record,
        mount_point='auth-system'
    )

    return response['data']['version']
```

## Key Rotation Procedures

### 1. JWT Signing Key Rotation

#### Automated Rotation Process

```python
import schedule
import time
from datetime import datetime, timedelta
from app.services.key_manager import KeyManager

class JWTKeyRotationService:
    def __init__(self):
        self.key_manager = KeyManager()

    def rotate_jwt_keys(self):
        """Perform JWT signing key rotation."""

        try:
            # Generate new key pair
            new_private_key, new_public_key = self.key_manager.generate_rsa_keypair(4096)

            # Generate key ID
            key_id = self.key_manager.generate_key_id(new_public_key)

            # Store new keys
            self.key_manager.store_jwt_keys(
                private_key=new_private_key,
                public_key=new_public_key,
                key_id=key_id,
                status='standby'
            )

            # Activate new key (promote from standby to active)
            self.key_manager.activate_jwt_key(key_id)

            # Mark previous key as deprecated (but keep for token validation)
            self.key_manager.deprecate_previous_jwt_key()

            # Schedule old key deletion (after all tokens expire)
            deletion_time = datetime.utcnow() + timedelta(days=7)  # Token max lifetime
            self.key_manager.schedule_key_deletion(key_id, deletion_time)

            # Log rotation event
            self.key_manager.log_key_rotation_event(
                key_type='JWT',
                old_key_id=self.key_manager.get_previous_key_id(),
                new_key_id=key_id,
                rotation_reason='scheduled'
            )

            print(f"JWT key rotation completed successfully. New key ID: {key_id}")

        except Exception as e:
            # Log error and alert security team
            self.key_manager.log_key_rotation_error('JWT', str(e))
            self.key_manager.send_security_alert(
                'JWT Key Rotation Failed',
                f'Error: {str(e)}'
            )
            raise

# Schedule automatic rotation
rotation_service = JWTKeyRotationService()
schedule.every(90).days.do(rotation_service.rotate_jwt_keys)

# Run scheduler
while True:
    schedule.run_pending()
    time.sleep(3600)  # Check every hour
```

#### Manual Emergency Rotation

```bash
#!/bin/bash
# Emergency JWT key rotation script

echo "Starting emergency JWT key rotation..."

# Generate new key pair
python3 -c "
from app.services.key_manager import KeyManager
km = KeyManager()
km.emergency_jwt_key_rotation(reason='security_incident')
"

# Verify rotation
python3 -c "
from app.services.key_manager import KeyManager
km = KeyManager()
if km.verify_jwt_key_rotation():
    print('Emergency rotation completed successfully')
else:
    print('Emergency rotation failed - manual intervention required')
    exit(1)
"

echo "Emergency JWT key rotation completed"
```

### 2. Data Encryption Key Rotation

```python
class DataEncryptionKeyRotation:
    def __init__(self):
        self.key_manager = KeyManager()
        self.db_manager = DatabaseManager()

    def rotate_data_encryption_keys(self):
        """Rotate data encryption keys with re-encryption of existing data."""

        try:
            # Generate new encryption key
            new_key = self.key_manager.generate_aes_key()
            new_key_id = self.key_manager.store_encryption_key(new_key, status='standby')

            # Re-encrypt existing data with new key
            self.re_encrypt_sensitive_data(new_key_id)

            # Activate new key
            self.key_manager.activate_encryption_key(new_key_id)

            # Schedule old key deletion
            self.key_manager.schedule_old_key_deletion(days=30)

            # Log rotation
            self.key_manager.log_key_rotation_event(
                key_type='DATA_ENCRYPTION',
                new_key_id=new_key_id,
                rotation_reason='scheduled'
            )

        except Exception as e:
            self.key_manager.log_key_rotation_error('DATA_ENCRYPTION', str(e))
            raise

    def re_encrypt_sensitive_data(self, new_key_id):
        """Re-encrypt all sensitive data with new encryption key."""

        # Get list of encrypted fields
        encrypted_fields = [
            ('user_credentials', 'password_history'),
            ('user_sessions', 'device_fingerprint'),
            ('auth_audit_log', 'security_context'),
            # Add other encrypted fields
        ]

        for table, field in encrypted_fields:
            self.re_encrypt_table_field(table, field, new_key_id)

    def re_encrypt_table_field(self, table, field, new_key_id):
        """Re-encrypt a specific table field with new key."""

        # Process in batches to avoid memory issues
        batch_size = 1000
        offset = 0

        while True:
            records = self.db_manager.get_encrypted_records(
                table, field, batch_size, offset
            )

            if not records:
                break

            for record in records:
                # Decrypt with old key
                decrypted_data = self.key_manager.decrypt_field(
                    record[field],
                    record['encryption_key_id']
                )

                # Encrypt with new key
                encrypted_data = self.key_manager.encrypt_field(
                    decrypted_data,
                    new_key_id
                )

                # Update record
                self.db_manager.update_encrypted_field(
                    table,
                    record['id'],
                    field,
                    encrypted_data,
                    new_key_id
                )

            offset += batch_size
```

## Key Backup and Recovery

### 1. Key Backup Procedures

```python
class KeyBackupService:
    def __init__(self):
        self.key_manager = KeyManager()
        self.backup_storage = SecureBackupStorage()

    def create_key_backup(self):
        """Create encrypted backup of all cryptographic keys."""

        # Generate backup encryption key
        backup_key = self.key_manager.generate_backup_key()

        # Collect all keys for backup
        keys_to_backup = {
            'jwt_keys': self.key_manager.get_all_jwt_keys(),
            'encryption_keys': self.key_manager.get_all_encryption_keys(),
            'salt_keys': self.key_manager.get_all_salt_keys(),
            'metadata': {
                'backup_timestamp': datetime.utcnow().isoformat(),
                'backup_version': '1.0',
                'key_count': 0
            }
        }

        # Count total keys
        total_keys = sum(len(keys) for keys in keys_to_backup.values() if isinstance(keys, list))
        keys_to_backup['metadata']['key_count'] = total_keys

        # Encrypt backup data
        encrypted_backup = self.key_manager.encrypt_backup_data(
            keys_to_backup,
            backup_key
        )

        # Store backup in multiple locations
        backup_locations = [
            'primary_backup_vault',
            'secondary_backup_vault',
            'offline_backup_storage'
        ]

        backup_id = self.generate_backup_id()

        for location in backup_locations:
            self.backup_storage.store_backup(
                backup_id,
                encrypted_backup,
                location
            )

        # Store backup key separately (split into shares)
        self.store_backup_key_shares(backup_key, backup_id)

        return backup_id

    def store_backup_key_shares(self, backup_key, backup_id):
        """Store backup key using Shamir's Secret Sharing."""

        from secretsharing import SecretSharer

        # Split backup key into 5 shares, requiring 3 to reconstruct
        shares = SecretSharer.split_secret(backup_key.hex(), 3, 5)

        # Store shares with different custodians
        custodians = [
            'security_lead',
            'engineering_manager',
            'cto',
            'compliance_officer',
            'external_escrow'
        ]

        for i, (custodian, share) in enumerate(zip(custodians, shares)):
            self.backup_storage.store_key_share(
                backup_id,
                f"share_{i+1}",
                share,
                custodian
            )
```

### 2. Key Recovery Procedures

```python
class KeyRecoveryService:
    def __init__(self):
        self.key_manager = KeyManager()
        self.backup_storage = SecureBackupStorage()

    def recover_keys_from_backup(self, backup_id, key_shares):
        """Recover cryptographic keys from encrypted backup."""

        try:
            # Validate minimum number of shares
            if len(key_shares) < 3:
                raise ValueError("Insufficient key shares for recovery")

            # Reconstruct backup encryption key
            from secretsharing import SecretSharer
            backup_key = SecretSharer.recover_secret(key_shares)

            # Retrieve encrypted backup
            encrypted_backup = self.backup_storage.retrieve_backup(backup_id)

            # Decrypt backup data
            backup_data = self.key_manager.decrypt_backup_data(
                encrypted_backup,
                bytes.fromhex(backup_key)
            )

            # Validate backup integrity
            if not self.validate_backup_integrity(backup_data):
                raise ValueError("Backup integrity validation failed")

            # Restore keys to key management system
            self.restore_keys_to_system(backup_data)

            # Log recovery event
            self.key_manager.log_key_recovery_event(
                backup_id,
                backup_data['metadata']['key_count']
            )

            return True

        except Exception as e:
            self.key_manager.log_key_recovery_error(backup_id, str(e))
            raise

    def validate_backup_integrity(self, backup_data):
        """Validate the integrity of recovered backup data."""

        required_sections = ['jwt_keys', 'encryption_keys', 'salt_keys', 'metadata']

        for section in required_sections:
            if section not in backup_data:
                return False

        # Validate metadata
        metadata = backup_data['metadata']
        if 'backup_timestamp' not in metadata or 'key_count' not in metadata:
            return False

        # Count keys and validate against metadata
        actual_key_count = sum(
            len(keys) for section, keys in backup_data.items()
            if section != 'metadata' and isinstance(keys, list)
        )

        return actual_key_count == metadata['key_count']
```

## Emergency Procedures

### 1. Key Compromise Response

```bash
#!/bin/bash
# Emergency key compromise response script

echo "EMERGENCY: Key compromise detected - initiating response"

# Step 1: Immediately revoke compromised keys
python3 -c "
from app.services.key_manager import KeyManager
km = KeyManager()
km.emergency_key_revocation('$1')  # Key ID passed as argument
"

# Step 2: Generate and deploy new keys
python3 -c "
from app.services.key_manager import KeyManager
km = KeyManager()
km.emergency_key_replacement('$1')
"

# Step 3: Invalidate all existing sessions
python3 -c "
from app.services.session_manager import SessionManager
sm = SessionManager()
sm.invalidate_all_sessions('key_compromise')
"

# Step 4: Notify security team
python3 -c "
from app.services.notification_service import NotificationService
ns = NotificationService()
ns.send_emergency_alert('Key Compromise', 'Key $1 has been compromised and replaced')
"

echo "Emergency key compromise response completed"
```

### 2. Key Loss Recovery

```python
class EmergencyKeyRecovery:
    def __init__(self):
        self.key_manager = KeyManager()
        self.backup_service = KeyBackupService()

    def initiate_key_loss_recovery(self, lost_key_types):
        """Initiate recovery process for lost cryptographic keys."""

        # Step 1: Assess impact
        impact_assessment = self.assess_key_loss_impact(lost_key_types)

        # Step 2: Activate emergency procedures
        if impact_assessment['severity'] == 'critical':
            self.activate_emergency_mode()

        # Step 3: Recover from backup
        latest_backup = self.backup_service.get_latest_backup()
        recovery_success = self.recover_from_backup(latest_backup, lost_key_types)

        if not recovery_success:
            # Step 4: Generate new keys if recovery fails
            self.generate_replacement_keys(lost_key_types)

        # Step 5: Validate system integrity
        self.validate_system_integrity()

        # Step 6: Resume normal operations
        self.deactivate_emergency_mode()

    def activate_emergency_mode(self):
        """Activate emergency mode to prevent further damage."""

        # Disable non-essential authentication operations
        self.key_manager.set_emergency_mode(True)

        # Alert all stakeholders
        self.send_emergency_notifications()

        # Enable enhanced logging
        self.enable_emergency_logging()
```

## Compliance and Audit

### 1. Key Management Audit Trail

```python
class KeyManagementAudit:
    def __init__(self):
        self.audit_logger = AuditLogger()

    def log_key_operation(self, operation_type, key_id, details):
        """Log all key management operations for audit purposes."""

        audit_record = {
            'timestamp': datetime.utcnow().isoformat(),
            'operation_type': operation_type,
            'key_id': key_id,
            'user_id': self.get_current_user_id(),
            'session_id': self.get_current_session_id(),
            'ip_address': self.get_client_ip(),
            'details': details,
            'compliance_flags': self.get_compliance_flags(operation_type)
        }

        self.audit_logger.log_audit_event(audit_record)

    def generate_compliance_report(self, start_date, end_date):
        """Generate compliance report for key management activities."""

        audit_records = self.audit_logger.get_audit_records(start_date, end_date)

        report = {
            'report_period': f"{start_date} to {end_date}",
            'total_operations': len(audit_records),
            'operations_by_type': self.group_by_operation_type(audit_records),
            'key_rotations': self.count_key_rotations(audit_records),
            'security_events': self.identify_security_events(audit_records),
            'compliance_violations': self.identify_violations(audit_records)
        }

        return report
```

### 2. Regular Key Health Checks

```python
def perform_key_health_check():
    """Perform comprehensive health check of all cryptographic keys."""

    health_report = {
        'timestamp': datetime.utcnow().isoformat(),
        'jwt_keys': check_jwt_key_health(),
        'encryption_keys': check_encryption_key_health(),
        'salt_keys': check_salt_key_health(),
        'overall_status': 'healthy'
    }

    # Check for any issues
    issues = []
    for key_type, status in health_report.items():
        if isinstance(status, dict) and status.get('status') != 'healthy':
            issues.append(f"{key_type}: {status.get('issue', 'unknown')}")

    if issues:
        health_report['overall_status'] = 'issues_detected'
        health_report['issues'] = issues

        # Alert security team
        send_key_health_alert(issues)

    return health_report

# Schedule regular health checks
schedule.every().day.at("02:00").do(perform_key_health_check)
```

## Documentation and Training

### 1. Key Management Documentation

- **Key Generation Procedures**: Step-by-step key generation processes
- **Storage Security Requirements**: Security requirements for key storage
- **Rotation Schedules**: Automated and manual rotation procedures
- **Emergency Procedures**: Response procedures for key compromise or loss
- **Compliance Requirements**: Regulatory and industry compliance requirements

### 2. Training Requirements

- **Security Team**: Advanced key management and cryptographic concepts
- **Development Team**: Secure key usage and integration practices
- **Operations Team**: Key rotation and emergency response procedures
- **Management**: Key management governance and compliance requirements

## Contact Information

### Emergency Contacts

- **Security Team Lead**: security-lead@company.com
- **Cryptography Expert**: crypto-expert@company.com
- **Key Custodians**: custodian-1@company.com, custodian-2@company.com
- **Emergency Response**: emergency@company.com

### Vendor Contacts

- **HSM Vendor Support**: hsm-support@vendor.com
- **Key Vault Support**: vault-support@vendor.com
- **Security Consultant**: consultant@security-firm.com
