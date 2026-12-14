# Deprecate Weak Hashing Algorithms

## Why It Matters

Cryptographic algorithms such as MD5, SHA-1, and DES are mathematically broken and vulnerable to practical collision attacks and pre-image attacks. Using deprecated algorithms for cryptographic signatures, digital certificates, or password verification allows attackers to generate colliding payloads or reverse credentials.

## Vulnerable Example

```javascript
// Vulnerable: using MD5 for password digest
const hash = crypto.createHash("md5").update(password).digest("hex");
```

## How to Fix

Use modern cryptographic hash functions (SHA-256 or SHA-3) for message integrity, and use memory-hard hashing schemes (Argon2id or bcrypt) for passwords.

## Remediated Example

```javascript
// Remediated: password hashing with bcrypt/Argon2
import bcrypt from "bcrypt";
const hash = await bcrypt.hash(password, 12);
```

## Configuration References

- [`.secureflow.yml`](../../.secureflow.yml) - Repository-level YAML configuration.
- [`.secureflow.json`](../../.secureflow.json) - Repository-level JSON configuration.
