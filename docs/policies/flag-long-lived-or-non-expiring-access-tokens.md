# Flag Long-Lived or Non-Expiring Access Tokens

## Why It Matters

Issuing authentication tokens, API credentials, or session cookies without expiration timestamps or with excessively long lifetimes (e.g., years) drastically increases the window of vulnerability if a secret token is intercepted, logged, or leaked.

## Vulnerable Example

```javascript
// Vulnerable: JWT issued without expiration lifetime
const token = jwt.sign({ userId: user.id }, JWT_SECRET);
```

## How to Fix

Enforce short token lifetimes (e.g. 15 to 60 minutes) and use refresh token rotation for session renewal.

## Remediated Example

```javascript
// Remediated: explicit expiration timestamp
const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: "1h" });
```

## Configuration References

- [`.secureflow.yml`](../../.secureflow.yml) - Repository-level YAML configuration.
- [`.secureflow.json`](../../.secureflow.json) - Repository-level JSON configuration.
