<div align="center">

# AegisID

### Enterprise Authentication & Identity Management Platform

Secure identity for service-oriented applications: RS256 tokens, rotating refresh credentials, OAuth2 login, RBAC, and auditable administration.

[![CI](https://github.com/pasinduh2002/AegisID/actions/workflows/ci.yml/badge.svg)](https://github.com/pasinduh2002/AegisID/actions/workflows/ci.yml)
![Java 21](https://img.shields.io/badge/Java-21-orange)
![Spring Boot 3](https://img.shields.io/badge/Spring%20Boot-3.5-brightgreen)
![Docker](https://img.shields.io/badge/Docker-Compose-blue)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

</div>

## Overview

AegisID is a Java 21, Spring Boot identity platform built as a Maven multi-module system. The Spring Cloud Gateway is the public entry point; it routes to a dedicated authentication service and a protected demo resource service. PostgreSQL stores identity and security state, while Redis backs gateway rate limiting.

The project demonstrates production-minded IAM patterns rather than an external identity provider integration: BCrypt password hashes, short-lived RS256 access tokens, hashed and rotated opaque refresh tokens, token-family reuse detection, OAuth2 account linking, role-based authorization, audit events, and brute-force lockouts.

## Features

- Registration with email validation and a 12–72 printable-ASCII password policy requiring uppercase, lowercase, a digit, and a symbol; passwords use BCrypt strength 12.
- 15-minute RS256 JWTs and seven-day opaque refresh tokens; refresh values are SHA-256 hashed at rest.
- Refresh rotation is serialized per token; reuse revokes every credential in that token family.
- Logout revokes the presented refresh token. Access tokens expire within 15 minutes.
- Google and GitHub OAuth2 login provisions or links accounts and returns AegisID tokens. Email-based linking is permitted only for providers asserting a verified email.
- `ADMIN`, `MANAGER`, and `USER` roles with method-level authorization and administrative account operations.
- Paginated, filterable audit logs containing event, user, source IP, user agent, and timestamp.
- Five consecutive incorrect passwords trigger a 15-minute automatic lock.
- Redis-backed gateway rate limiting on `/api/auth/**`; JWT verification uses the auth service JWKS endpoint.
- Flyway-managed PostgreSQL schema, Bean Validation, structured API errors, OpenAPI/Swagger UI, Docker Compose, and CI.

## Architecture

```mermaid
flowchart LR
  Client --> Gateway["Spring Cloud Gateway :8080"]
  Gateway --> Auth["Auth Service :8081"]
  Gateway --> Resources["Demo Resource Service :8082"]
  Auth --> DB[(PostgreSQL)]
  Gateway --> Redis[(Redis)]
  Gateway -. "JWKS signature validation" .-> Auth
  Resources -. "JWKS signature validation" .-> Auth
```

Services independently validate tokens, so internal calls to the resource service still enforce roles. Auth signing keys are supplied from environment variables; only the public key material is exposed through `/.well-known/jwks.json`.

### Login sequence

```mermaid
sequenceDiagram
  participant C as Client
  participant G as Gateway
  participant A as Auth Service
  participant D as PostgreSQL
  C->>G: POST /api/auth/login
  G->>A: Forward request (rate limited)
  A->>D: Verify BCrypt hash and account state
  A->>D: Store hash of new refresh token
  A-->>C: RS256 access token + opaque refresh token
```

### Refresh and reuse detection

```mermaid
sequenceDiagram
  participant C as Client
  participant A as Auth Service
  participant D as PostgreSQL
  C->>A: POST /api/auth/refresh
  A->>D: Lock and find presented token hash
  A->>D: Revoke old token; add next token to same family
  A-->>C: New access and refresh tokens
  C->>A: Replay old refresh token
  A->>D: Revoke entire token family
  A-->>C: 401 Unauthorized
```

### OAuth2 sequence

```mermaid
sequenceDiagram
  participant C as Browser
  participant A as Auth Service
  participant P as Google or GitHub
  participant D as PostgreSQL
  C->>A: GET /oauth2/authorization/google
  A-->>C: Redirect to provider
  C->>P: Authenticate and authorize
  P-->>A: OAuth2 callback
  A->>D: Resolve provider account; link/create identity
  A-->>C: Redirect with AegisID tokens in URL fragment
```

## Tech stack

| Area | Technology |
|---|---|
| Runtime | Java 21, Spring Boot 3.5, Spring Security 6 |
| Modules | Maven: `auth-service`, `gateway-service`, `resource-service` |
| Persistence | Spring Data JPA, PostgreSQL 16, Flyway |
| Tokens | JJWT, RS256, JSON Web Key Set |
| OAuth | Spring Security OAuth2 Client (Google and GitHub) |
| Gateway | Spring Cloud Gateway, Redis rate limiter |
| API docs | springdoc OpenAPI / Swagger UI |
| Delivery | Docker Compose, GitHub Actions |
| Tests | JUnit 5, Mockito, Testcontainers dependencies |

## Quick start

Requirements: Docker Compose v2 and a shell with OpenSSL and `base64`.

```bash
cp .env.example .env
```

Set a local database password in `.env`. Generate a local RSA key pair and export the base64-encoded DER keys for Compose. These commands create private material only in an ignored local directory:

```bash
mkdir -p .local-secrets && chmod 700 .local-secrets
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out .local-secrets/private.pem
openssl pkey -in .local-secrets/private.pem -pubout -out .local-secrets/public.pem
export JWT_PRIVATE_KEY="$(openssl pkcs8 -topk8 -nocrypt -in .local-secrets/private.pem -outform DER | base64 -w0)"
export JWT_PUBLIC_KEY="$(openssl pkey -pubin -in .local-secrets/public.pem -outform DER | base64 -w0)"
```

Optionally export bootstrap admin credentials. The password must satisfy the registration password policy.

```bash
export BOOTSTRAP_ADMIN_EMAIL=admin@example.com
export BOOTSTRAP_ADMIN_PASSWORD='Use-A-Unique-Strong-Password-123!'
docker compose up --build
```

The gateway listens on `http://localhost:8080`. Swagger UI is available at `http://localhost:8080/swagger-ui.html`; the auth service health endpoint is available internally at `/actuator/health`. Stop the stack with `docker compose down`; add `-v` only when intentionally deleting local database state.

### OAuth credentials

Create OAuth applications in Google Cloud Console and GitHub Developer Settings. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID`, and `GITHUB_CLIENT_SECRET` in `.env`, then restart the stack. Configure these callback URLs with each provider:

- Google: `http://localhost:8080/login/oauth2/code/google`
- GitHub: `http://localhost:8080/login/oauth2/code/github`

Start login at `/oauth2/authorization/google` or `/oauth2/authorization/github`. Configure `OAUTH_SUCCESS_REDIRECT_URI` to the front-end callback page. The OAuth response puts tokens in the URL fragment (not the HTTP request or Referer); the client should remove the fragment after securely consuming it.

## API reference

Base URL: `http://localhost:8080`. Full OpenAPI JSON and Swagger UI are served by the auth service through the gateway.

| Method | Path | Access |
|---|---|---|
| POST | `/api/auth/register` | Public |
| POST | `/api/auth/login` | Public |
| POST | `/api/auth/refresh` | Public, refresh token required |
| POST | `/api/auth/logout` | Public, refresh token required |
| GET | `/.well-known/jwks.json` | Public |
| GET | `/api/users/me` | Authenticated |
| GET | `/api/admin/users` | ADMIN |
| PUT | `/api/admin/users/{id}/roles` | ADMIN |
| PUT | `/api/admin/users/{id}/lock` | ADMIN |
| PUT | `/api/admin/users/{id}/deactivate` | ADMIN |
| GET | `/api/admin/audit-logs` | ADMIN |
| GET | `/api/resources/public` | Public |
| GET | `/api/resources/user` | USER, MANAGER, ADMIN |
| GET | `/api/resources/manager` | MANAGER, ADMIN |
| GET | `/api/resources/admin` | ADMIN |

Audit logs accept `event`, `userId`, `from`, and `to` filters and Spring pagination parameters (`page`, `size`, `sort`).

Register:

```json
{"email":"user@example.com","password":"Strong-Password-123!"}
```

Login returns `accessToken`, `refreshToken`, `tokenType`, and `expiresIn` (seconds). Send the access token using the standard bearer-token format in the `Authorization` header. Refresh and logout accept `{"refreshToken":"<opaque-token>"}`.

## Security decisions

- **RS256:** Auth service retains the private signing key; gateways and resource services need only the public JWKS to validate tokens. This avoids distributing shared signing secrets across services.
- **Short access lifetime:** A 15-minute lifetime limits the usefulness of a stolen bearer token while avoiding a database lookup on every API request.
- **Hashed refresh values and rotation:** Database disclosure does not reveal usable refresh credentials. One-time rotation and row locking prevent concurrent replay; reuse revokes the whole token family.
- **BCrypt strength 12:** Adaptive password hashing raises the cost of offline password guessing.
- **Verified-email OAuth linking:** Prevents an unverified provider email from taking over an existing local account.
- **JWT roles and method security:** Role claims are checked at gateway and resource boundaries, with method-level authorization on admin operations.
- **Environment-only secrets:** Signing keys, database password, OAuth client secrets, and bootstrap credentials are configured from environment variables; `.env` and private-key artifacts are ignored.

## Testing

Run all module tests and packaging with a Java 21 JDK:

```bash
mvn verify
```

The auth tests cover password policy, generic login failures, lockout after five failures, RS256/JWKS issuance, and refresh-token hashing/rotation/reuse detection. The project includes Testcontainers dependencies for future PostgreSQL integration tests.

## Project structure

```text
auth-service/       Registration, login, OAuth2, JWT/JWKS, refresh tokens, RBAC, audit
gateway-service/    Routing, JWT validation, and Redis rate limiting
resource-service/   Demo endpoints protected by USER/MANAGER/ADMIN
docs/               Architecture and API reference published to GitHub Pages
.github/workflows/  Maven/container CI and documentation deployment
docker-compose.yml  PostgreSQL, Redis, and all three services
```

## Roadmap

- Add MFA/TOTP enrollment, recovery codes, and step-up authentication.
- Add OIDC discovery metadata and broader OIDC provider support.
- Add PostgreSQL Testcontainers integration coverage and raise auth-service coverage toward 70%.

## Author

**Pasindu Harsha** — [@pasinduh2002](https://github.com/pasinduh2002)
