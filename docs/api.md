---
title: API Reference
---

# API reference

All API routes are available through the gateway at `http://localhost:8080`.
The interactive OpenAPI UI runs at `/swagger-ui.html` on the auth service.

| Method | Path | Access |
|---|---|---|
| POST | `/api/auth/register` | Public |
| POST | `/api/auth/login` | Public |
| POST | `/api/auth/refresh` | Public; opaque refresh token required |
| POST | `/api/auth/logout` | Public; opaque refresh token required |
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

Audit log filters: `event`, `userId`, `from`, and `to`; pagination uses Spring's
`page`, `size`, and `sort` parameters. OAuth login starts at
`/oauth2/authorization/google` or `/oauth2/authorization/github`.
