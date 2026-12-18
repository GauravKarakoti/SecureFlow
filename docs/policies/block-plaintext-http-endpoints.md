# Block Plaintext HTTP Endpoints

## Why It Matters

Configuring API clients or webhooks to use unencrypted HTTP URLs (`http://`) transmits headers, authentication tokens, cookies, and request bodies in plain text over the network, allowing adversaries on the wire to eavesdrop or execute man-in-the-middle (MitM) attacks.

## Vulnerable Example

```javascript
// Vulnerable: unencrypted cleartext HTTP endpoint
const endpoint = "http://api.internal-services.com/v1/auth";
const res = await fetch(endpoint, { headers: { Authorization: `Bearer ${token}` } });
```

## How to Fix

Use HTTPS with TLS 1.3 encryption for all external communication endpoints and API clients.

## Remediated Example

```javascript
// Remediated: secure HTTPS endpoint
const endpoint = "https://api.internal-services.com/v1/auth";
const res = await fetch(endpoint, { headers: { Authorization: `Bearer ${token}` } });
```

## Configuration References

- [`.secureflow.yml`](../../.secureflow.yml) - Repository-level YAML configuration.
- [`.secureflow.json`](../../.secureflow.json) - Repository-level JSON configuration.
