# Admin service principals (revocable machine tokens)

Machine-facing admin credentials for the invite / provisioning path. Opaque bearer tokens; only a SHA-256 base64url hash is stored. Tokens are individually revocable.

## What this is for

Surreal CK (and similar callers) need to:

1. `GET /admin/tenants` — resolve tenant by slug (`tenant.read`)
2. `GET /admin/tenants/:tenantId/users` — look up users (`user.read`)
3. `POST /admin/tenants/:tenantId/users` — provision a user (`user.provision` or `user.write`)

without embedding the human admin bootstrap password in application secrets.

Provisioning a company tenant (see `docs/company-tenant.md`) also creates tenants and OIDC clients, sets client agent policy, and rotates signing keys. Those routes have their own scopes, listed below.

## Red line: human admin password

- Human admin login remains whitelist email + one shared PBKDF2 bootstrap hash.
- Service configuration **must not** reference the human admin password.
- Putting the admin password into GitHub secrets, CI env, or app config is a **red line**.
- Rotating a service principal never touches the human password.

`management_api_token` remains client-registration only. It is not a substitute for these principals and cannot call the user-provision routes.

## Invite scopes

| Scope | Routes |
| --- | --- |
| `tenant.read` | `GET /admin/tenants` |
| `tenant.write` | `POST /admin/tenants`, `PATCH /admin/tenants/:tenantId` |
| `user.read` | `GET /admin/tenants/:tenantId/users` |
| `user.provision` | Provision and reissue activation; cancel a pending provision with its original proof |
| `user.write` | All provision operations plus `PATCH /admin/tenants/:tenantId/users/:userId` |
| `client.read` | `GET /admin/tenants/:tenantId/clients`, `GET /admin/tenants/:tenantId/clients/:clientId` |
| `client.write` | `POST /admin/tenants/:tenantId/clients`, `PATCH /admin/tenants/:tenantId/clients/:clientId`, `DELETE /admin/tenants/:tenantId/clients/:clientId`, `POST /admin/tenants/:tenantId/clients/:clientId/secret/reset`, `PATCH /admin/tenants/:tenantId/clients/:clientId/auth-method-policy` |
| `key.rotate` | 读状态、预发布和激活；紧急吊销仅人类管理员（[手册](signing-key-rotation.md)） |

`user.provision` is kept for compatibility: it opens users and reissues activation, as `user.write` does. A principal without the route's scope gets **403**. Human admin sessions are not limited by scope.

For a multi-step provision, generate a fresh random UUID and persist it before the request. Include its unpadded base64url SHA-256 as `cancellation_token_hash` when provisioning a human. A compatible IdP returns `cancellable: true`. To roll back, send the original UUID as `cancellation_token` to `POST /admin/tenants/:tenantId/users/cancel-provision`. The operation only deletes an unactivated human backed by that tenant's original proof (204 on success or absence, 409 if the user is no longer pending). Activation tokens and reissued links are not cancellation proofs.

Cancellation also reserves the proof if the request has not committed yet. A delayed provision using that proof is rejected; never reuse a proof for a new attempt.

These routes are human-only. A service principal gets **403** on them whatever its scopes:

- `GET /admin/service-principals`, `POST /admin/service-principals`, `POST /admin/service-principals/:principalId/revoke` (mint, list, revoke)
- `GET /admin/tenants/:tenantId`
- `DELETE /admin/tenants/:tenantId`

`tenant.delete` is not a scope. Deleting a tenant needs a human admin session.

## Auth outcomes

| Condition | Status |
| --- | --- |
| Missing / malformed / unknown bearer | 401 |
| Hash found, `status=revoked` | 403 |
| Active principal, route outside its scopes | 403 |

## Mint (human admin session only)

```bash
# 1. Human admin login (interactive / operator machine only)
curl -X POST https://o.maplayer.top/admin/login \
  -H "Content-Type: application/json" \
  -d '{"email":"<whitelist-email>","password":"<bootstrap-password>"}'
# → { "session_token": "..." }

# 2. Mint a principal
curl -X POST https://o.maplayer.top/admin/service-principals \
  -H "Authorization: Bearer <session_token>" \
  -H "Content-Type: application/json" \
  -d '{"label":"surreal-ck-invite","scopes":["tenant.read","user.read","user.provision"]}'
# → { "id":"...", "label":"...", "scopes":[...], "status":"active", "token":"<ONCE>" }
```

Store `token` in the caller secret store immediately. It is returned **once** and is never written to audit payloads, logs, or list responses.

## List

```bash
curl https://o.maplayer.top/admin/service-principals \
  -H "Authorization: Bearer <session_token>"
# → { "service_principals": [ { id, label, scopes, status, created_at, revoked_at, created_by } ] }
```

No `token` or hash fields.

## Revoke

```bash
curl -X POST https://o.maplayer.top/admin/service-principals/<principal-id>/revoke \
  -H "Authorization: Bearer <session_token>"
```

The same bearer then receives **403** on all admin routes. Existing users are untouched.

## Rotate

1. Mint a new principal with the same scopes.
2. Update the caller to the new token.
3. Revoke the old principal id.

Do not change the human bootstrap password as part of rotation.

## Call with a service token

```bash
curl https://o.maplayer.top/admin/tenants \
  -H "Authorization: Bearer <service-token>"

curl -X POST https://o.maplayer.top/admin/tenants/<tenantId>/users \
  -H "Authorization: Bearer <service-token>" \
  -H "Content-Type: application/json" \
  -d '{"email":"user@example.com","display_name":"User"}'
```

Successful `user.provisioned` / `user.provision.failed` audit events use `actorType=service_principal` and `actorId=<principal id>` (table id, not the token). Payloads never include the bearer, invitation token, or activation URL.

### Invitation email with copy fallback

`POST /admin/tenants/<tenantId>/users` and `POST /admin/tenants/<tenantId>/users/<userId>/reissue-activation` accept `"send_invitation": true` from either human admin sessions or service principals. The service principal gains no new activation-link capability: the same principal can already receive the manual `activation_url` without this flag.

When live tenant mail is enabled, the IdP attempts the invitation email and returns `email_delivery` (`sent`, `suppressed`, or `failed`) plus a one-time `activation_url` for the inviter's copy fallback. When mail is disabled or rate-limited, the request fails before provisioning with `email_delivery_disabled` or `email_rate_limited`; callers may retry without `send_invitation` to use the manual-link path. Invitation lifetime stays the standard 24 hours in both paths. Audit payloads may record only the bounded delivery outcome, never the token or URL.

Client, tenant, and key routes write the same actor fields for their audit events (for example `oidc.client.registered`, `oidc.client.updated`, `tenant.created`, `tenant.updated`, `signing_key.prepublished`、`signing_key.activated`).

## Notes

- `kind` (`human` or `agent`) is set when a user is opened and cannot change afterwards. A `PATCH` that includes `kind` returns **400** `kind_immutable`.
- `user.write` covers enabling and disabling users with `PATCH /admin/tenants/:tenantId/users/:userId` and body `{"status":"active"|"disabled"}`.
- `client.write` covers the custom claims and agent policy fields on `PATCH /admin/tenants/:tenantId/clients/:clientId`: `access_token_custom_claims`, `machine_token_ttl_seconds`, `agent_token_exchange_enabled`, and `agent_claim_source_client_id`. Clients that use `client_credentials` accept only fixed custom claims.

## Storage

D1 table `admin_service_principals` (migration `0014_admin_service_principals.sql`): append-only schema. Sessions stay in KV; principals live in D1 so revocation survives Worker restarts.


## 自部署订单身份开通

为交付服务签发独立的 service principal，开通只需 `delivery.identity.provision`。只读停用预览可使用单独的 `delivery.identity.read` 主体。由现有的人类管理员入口签发和撤销，沿用凭据只返回一次、D1 只保存哈希的规则。

| 方法与路径（OIDC HTTPS 主机） | 行为 |
| --- | --- |
| `GET /admin/self-host-deliveries/:slug` | 核对租户归属，返回 ID、slug、issuer、状态。租户不存在时返回 `404 delivery_not_found`。两种权限均可用。 |
| `PUT /admin/self-host-deliveries/:slug` | 创建平台路径租户，稳定 ID 与 slug 相同。 |
| `PUT /admin/self-host-deliveries/:slug/client` | 用交付服务预先持久化的 client secret 和 hook secret 注册 `<slug>-web`。回调、audience、hook 由客户域名派生，校验六项 access token 映射，只开放密码登录且关闭注册。 |
| `PUT /admin/self-host-deliveries/:slug/administrator` | 核对同单客户端及其 secret，用已有的用户开通流程创建 `<slug>-admin` 并返回一次性激活链接与有效期。 |

写操作要求 `delivery.identity.provision`。约定 slug 为 `byoc-` 加 40 位小写十六进制字符。通用租户 API 分配 UUID，无法声明同名租户为交付租户。交付接口遇到已停用租户、配置冲突或不匹配的凭据时返回 `409`。重放相同请求补齐缺失步骤并保留已写入的秘密和记录。激活链接使用开通请求预先保存的随机 token，IdP 保存哈希，重放可取回同一未过期、未消费的链接。链接由人类管理员核验后可按既有 API 补发。

这两种权限均没有通用租户读写、用户编辑、客户端密钥轮换、签名密钥轮换、停用或删除权限。退款停用须由运营核对订单并确认，再用现有租户状态更新接口操作。已发出的访问 token 仍受自己的有效期和离线验签方约束。
