---
name: hunt-bfla
description: Test action-level authorization (BFLA) on any target.
version: 1.0.0
author: Raphael
license: Apache-2.0
platforms: [linux, macos, windows]
metadata:
  raphael:
    tags: [pentest, bfla, authorization, api]
    category: security
---

# Hunt BFLA Skill

BFLA is action-level authorization failure: callers invoke functions — endpoints, mutations, admin tools — they are not entitled to. It appears when enforcement differs across transports, gateways, or roles, or when services trust client hints. The fix is always binding subject × action at the service that performs the action.

## When to Use

- App exposes admin/staff actions; test whether a basic user can invoke them
- Feature gates enforced only at the edge or in the UI
- Same action exists on multiple transports (REST, GraphQL, gRPC, WebSocket) with suspicion of inconsistent checks
- Gateways or backends may trust injected identity headers (`X-User-Id`, `X-Role`)
- Background jobs, webhooks, or queues perform privileged actions — re-check callers

Crown jewels: role/permission changes, impersonation/sudo, refunds/credits/approvals, data deletion, 2FA resets, invite/accept into orgs. A basic token that flips any of these is Critical.

## Prerequisites

- Tokens/sessions for at least two roles (basic + admin; ideally unauthenticated, basic, premium, staff)
- A mapped action list: admin consoles, GraphQL mutations, gRPC methods, hidden UI buttons
- `terminal` for scripted request runs; `browser_exec` when the gate is client-side UI
- Written authorization for state-changing requests

## How to Run

1. **Build the Actor × Action matrix** — rows: unauth, basic, premium, staff/admin; columns: every privileged action you found. Enumerate actions per role from UI, docs, GraphQL schema, gRPC reflection, and mobile bundles.
2. **Obtain tokens** for each role.
3. **Exercise every action** across all transports and encodings (JSON, form, multipart), including method overrides:
   ```
   # basic token vs admin-only action
   curl -s -X POST https://$TARGET/api/admin/users/42/promote -H "Authorization: Bearer $BASIC_TOKEN"
   ```
4. **Vary headers and selectors** — org/tenant/project headers; test behind the gateway and direct-to-service; supply conflicting identity headers and observe which source wins:
   ```
   curl -s -X POST https://$TARGET/api/admin/export -H "Authorization: Bearer $BASIC_TOKEN" -H "X-Role: admin"
   ```
5. **Include background flows** — create export/import jobs, then try to finalize/approve others' jobs; replay webhook endpoints that perform privileged actions.
6. **Prove with a minimal PoC** — one request that flips a privileged field or invokes an admin method with a basic token. Record in `./pentest-findings/findings.json` (see Verification).

## Quick Reference

| Bypass class | Probe |
|---|---|
| Verb drift | GET that mutates; POST vs PUT vs PATCH; `X-HTTP-Method-Override`/`_method` |
| Route shadowing | `/admin/v1` vs `/v2/admin`; legacy/mobile aliases skipping middleware |
| Header trust | Supply/remove `X-User-Id`, `X-Role`, `X-Organization`; contradict token claims |
| Feature flag bypass | Client-gated buttons → call the backend endpoint directly |
| Content-type paths | Send the action via the most permissive parser (JSON vs form vs multipart) |
| Batch jobs | Finalize/approve endpoints without actor re-check; replay webhooks |
| GraphQL | Per-mutation checks; aliases/batching to sneak privileged fields |
| gRPC | Direct calls with lower-role tokens; reflection to list hidden admin methods |
| WebSocket | Privileged events after joining standard channels; per-message authz missing |
| Cache key confusion | Cached authz decisions reused cross-user; test with `Vary` and session swaps |

GraphQL example — alias a privileged mutation with a basic token:

```graphql
mutation Promote($id:ID!){
  a: updateUser(id:$id, role: ADMIN){ id role }
}
```

## Procedure

1. **Surface enumeration.** Admin/staff consoles and APIs, support tools, internal-only endpoints exposed via gateway. GraphQL schemas: mutations and admin-only fields/types. Hidden buttons and disabled UI paths mapped to still-live endpoints.
2. **Collect signals.** 401/403 in UI but 200 via direct API; differing status codes across transports; actions succeeding via background jobs when direct call is denied; access changing with only a header edit and no token change.
3. **Test edge vs core mismatch.** The edge blocks an action but the core service RPC accepts it directly — reach internal services through exposed API routes or SSRF. Gateway-injected identity headers overriding token claims: test precedence with conflicting headers.
4. **Multi-tenant.** Actions requiring tenant admin enforced only by header/subdomain: attempt cross-tenant admin actions by switching selectors with the same token.
5. **Microservices.** Internal RPCs trusting upstream checks: verify each service re-enforces authz when reached directly.
6. **Escalate by impact.** Privilege escalation → monetary/state change → tenant-wide configuration, impersonation, or deletion → compliance/audit violations from bypassed approval workflows.

Full bypass-technique depth lives in references/broken_function_level_authorization.md.

## Pitfalls

- Treating UI as the gate — a hidden or disabled button does not disable the endpoint
- Concluding "authorized" from one transport — enforcement often differs between REST, GraphQL, gRPC, and WebSocket
- Assuming top-level GraphQL auth covers nested mutations or admin fields
- Trusting the gateway's identity headers — never trust client-provided identity
- Ignoring jobs and webhooks — finalize/approve must re-check the actor on every call
- Stopping at "403" — check the alternate route, alternate encoding, and alternate transport before moving on

## Verification

1. Show a lower-privileged principal successfully invoking the restricted action (same inputs) while the proper role succeeds and another lower role fails
2. Provide evidence across at least two transports or encodings demonstrating inconsistent enforcement
3. Demonstrate that removing/altering client-side gates (buttons/flags) does not affect backend success
4. Include durable state-change proof: before/after snapshots, audit logs, authoritative sources

False positives: read-only endpoints mislabeled as admin but publicly documented; feature toggles intentionally open to all roles with a clear policy; simulated environments where admin endpoints are stubbed with no side effects.

Record findings in `./pentest-findings/findings.json`:

```json
{"id": "bfla-001", "title": "Basic user can trigger admin refund via legacy route", "severity": "critical", "target": "app.example.com", "endpoint": "/api/v1/admin/refund", "vuln_class": "bfla", "evidence": "200 + state change with basic token; admin role required on /v2 route", "reproduction": "curl -X POST /api/v1/admin/refund -H 'Authorization: Bearer <basic>' -d '{...}'", "remediation": "enforce role check at the service performing the action, on every transport"}
```
