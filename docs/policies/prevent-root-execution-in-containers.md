# Prevent Root Execution in Containers

## Why It Matters

Executing containerized processes as the root user (UID 0) removes container isolation boundaries if a breakout vulnerability exists in the runtime (e.g., runc CVEs). A compromised root container process can obtain full host root equivalence.

## Vulnerable Example

```dockerfile
# Vulnerable: missing USER directive leaves default root execution
FROM node:20-alpine
WORKDIR /app
COPY . .
CMD ["node", "server.js"]
```

## How to Fix

Specify a dedicated non-root user and group in the Dockerfile, or enforce non-root security contexts in Kubernetes.

## Remediated Example

```dockerfile
# Remediated: execute with non-privileged node user
FROM node:20-alpine
WORKDIR /app
COPY . .
USER node
CMD ["node", "server.js"]
```

## Configuration References

- [`.secureflow.yml`](../../.secureflow.yml) - Repository-level YAML configuration.
- [`.secureflow.json`](../../.secureflow.json) - Repository-level JSON configuration.
