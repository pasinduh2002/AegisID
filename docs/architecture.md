---
title: Architecture
---

# Architecture

```mermaid
flowchart LR
  Client --> Gateway["Spring Cloud Gateway :8080"]
  Gateway --> Auth["Auth Service :8081"]
  Gateway --> Resource["Demo Resource Service :8082"]
  Auth --> DB[(PostgreSQL)]
  Gateway --> Redis[(Redis rate limit)]
  Gateway -. JWKS validation .-> Auth
  Resource -. JWKS validation .-> Auth
```

The gateway validates access-token signatures from the auth service's JWKS endpoint,
then routes requests to the identity or demo-resource service. The resource service
also validates tokens independently so direct internal calls cannot bypass access
checks. PostgreSQL stores identities, roles, refresh-token hashes, OAuth accounts,
and security audit events.

## Refresh rotation

```mermaid
sequenceDiagram
  Client->>Auth: POST /api/auth/refresh (opaque refresh token)
  Auth->>PostgreSQL: Find token hash with row lock
  Auth->>PostgreSQL: Revoke current token and store next hash in family
  Auth-->>Client: New RS256 access token + new refresh token
  Client->>Auth: Reuse an already revoked token
  Auth->>PostgreSQL: Revoke every token in token family
  Auth-->>Client: 401 Unauthorized
```
