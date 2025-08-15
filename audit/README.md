# Audit Cryptographic Keys

This directory contains cryptographic keys required for the audit logging system's tamper-proof functionality.

## Required Files

The following cryptographic key files are required but not included in version control for security reasons:

- `audit_signing_key.pem` - Private key for signing audit log entries
- `audit_signing_key.pub` - Public key for verifying audit log signatures

## Key Generation

To generate the required cryptographic keys, run the following commands:

### Generate RSA Key Pair (2048-bit)

```bash
# Generate private key
openssl genrsa -out audit_signing_key.pem 2048

# Extract public key
openssl rsa -in audit_signing_key.pem -pubout -out audit_signing_key.pub
```

### Alternative: Generate Ed25519 Key Pair (Recommended for better security)

```bash
# Generate private key
openssl genpkey -algorithm Ed25519 -out audit_signing_key.pem

# Extract public key
openssl pkey -in audit_signing_key.pem -pubout -out audit_signing_key.pub
```

## Security Notes

- Keep the private key (`audit_signing_key.pem`) secure and never commit it to version control
- The public key (`audit_signing_key.pub`) can be shared but should also be kept secure
- Rotate keys periodically according to your security policy
- Store keys in a secure key management system in production environments
- Ensure proper file permissions (600 for private key, 644 for public key)

## File Permissions

After generating the keys, set appropriate permissions:

```bash
chmod 600 audit_signing_key.pem
chmod 644 audit_signing_key.pub
```

## Usage

These keys are used by the audit logging system to:

- Sign audit log entries to prevent tampering
- Verify the integrity of audit logs
- Maintain a tamper-proof audit trail for compliance and security monitoring
