# engagement-guard

ARTEX-derived engagement toolkit for authorized engagements, ported onto Raphael's plugin surface:
target scope gate, interception approval rules, target noise governor, evidence-bound findings
ledger, asset graph with coverage ledger, and a recording traffic store with replay and a
plain-HTTP capture proxy. Nothing is active until you configure it.

## Settings

Add settings under `plugins.entries.engagement-guard.settings` in `config.yaml`:

```yaml
plugins:
  entries:
    engagement-guard:
      settings:
        scope:
          allow: ["example.com", "*.example.com", "10.0.0.0/8"]
          deny: ["billing.example.com"]
        approval_rules:
          - argv: ["git", "push"]        # terminal only; single simple command, exact argv prefix
          - regex: "DROP\\s+TABLE"       # searched in the call's command/code text (or JSON args)
            tool: terminal               # optional: string or list of tool names
            action: block                # default "approve" (Raphael human-approval gate)
            message: "destructive SQL blocked"
        noise:
          profile: balanced              # quiet | balanced | aggressive
          # rate: 5.0                     # per-host requests/second (overrides profile)
          # burst: 10                     # per-host burst
          # backoff_s: 10.0               # 429/503 backoff base; doubles per hit, capped 120s
        encrypt_at_rest: true            # optional; Fernet-encrypt findings/graph/traffic stores
```

Restart the session (or reload plugins) after editing — settings are read when the plugin loads.
Bundled plugins are opt-in: enable it first with `raphael plugins enable engagement-guard` (which
adds it to `plugins.enabled`).

## What each gate does

- **Scope gate** — extracts targets from `terminal` commands (URLs, IPv4 literals, bare hostnames),
  `browser_exec` code (URLs and IPs only — Python attribute chains are not targets), and `url`/`urls`/
  `href`/`link`/`uri` arguments of any tool. A call with a target outside the allow list (or inside the
  deny list) is blocked before it runs. A bare domain entry (`example.com`) covers its subdomains;
  `*.example.com` covers subdomains only; CIDR entries match IP literals. An empty scope disables
  the gate. A `deny` list with no `allow` list acts as a blocklist over every target; it does not
  become an empty allow list that blocks everything.
- **Interception rules** — `regex` rules run against the command/code string (or JSON args) and
  return `approve` (normal human-approval gate, `rule_key` `engagement-guard:rule:<n>`) or `block`.
  `argv` rules match the terminal command only when it is one simple command whose parsed argv starts
  with the pattern; pipes, lists, redirections, background jobs and `$(...)` never match. A block
  rule wins over an approve rule.
- **Noise governor** — per-host token bucket (`quiet` 1/s burst 2, `balanced` 5/s burst 10,
  `aggressive` 20/s burst 40). When a call would exceed the bucket, the hook blocks it with a
  retry-after hint instead of sleeping, and a blocked call spends no token. A `429` or `503` in a
  tool result starts an exponential backoff window for the hosts in that call's args.

## Findings ledger (tools)

Five tools, called directly by the model, keep findings bound to the traffic that proves them:

- `finding_record` — store `title`, `target`, `evidence` (verbatim quote), optional `proof`
  (captured response/body, raw or base64 gzip/deflate), `summary`, `severity`, `cwe`. The finding
  is `verified` / `proof-bound` only when the quote appears verbatim in the proof; otherwise it is
  `unverified-claim`.
- `finding_verify` — re-check a finding against a new `proof` + `quote`; it upgrades to verified only
  when the quote appears verbatim (raw or decoded body), and never downgrades a verified finding.
- `finding_retest` — record `Still reproducible`, `Fixed` or `Cannot confirm` with an optional note
  and fixed version. `Fixed` moves status to `fixed`; original evidence and proof are preserved.
- `finding_list` — list findings, filtered by `all`, `open`, `fixed` or `verified`.
- `finding_report` — render the ledger as a markdown report or JSON.

State is JSON under `<raphael home>/engagement-guard/findings.json` (atomic replace).

## Asset graph and coverage ledger (tools)

- `asset_observe` — record one asset of kind `root_domain`, `subdomain`, `ip`, `service`, `app` or
  `endpoint`; deduplicates and derives ancestors automatically
  (`endpoint → subdomain/app → root_domain`, `service → ip/subdomain`, endpoint `:port → service`).
- `asset_list` — list assets, filtered by kind or substring.
- `asset_import` — bulk import from CSV/plain lines (`kind,value[,port]`), a list of
  `{kind, value, port}` items, JSON text, or a ScopeSentry-style object of kind lists
  (`domains`, `subdomains`, `ips`, `services`, `sites`, `endpoints`); deduped into the graph.
- `asset_anchor` — anchor an `intent`, `fact` or `finding` to an asset. An anchored asset counts as
  tested in coverage.
- `intent_add` — record an intent node anchored to assets.
- `fact_add` — record a fact node, optionally derived from an intent, anchored to assets.
- `coverage_report` — tested/untested counts per asset kind as markdown or JSON.

State is JSON under `<raphael home>/engagement-guard/graph.json`.

## Traffic store and replay (tools + CLI)

- `traffic_record` — store one captured exchange (method, URL, request/response headers and bodies,
  clipped to 256 KiB each).
- `traffic_list` — list stored exchanges, optionally by exact host.
- `traffic_replay` — re-issue a stored exchange and record the new exchange. `method`, `url`,
  `request_headers` and `request_body` override the recorded values (headers merge over the stored
  ones), so a captured request can be tampered with and resent.
- `traffic_import_har` / `traffic_export_har` — import a browser HAR 1.2 file (headers, post body,
  base64 response bodies decoded) or export the store as HAR (covers authenticated HTTPS capture
  from a browser session, like ARTEX's capture extension).
- CLI: `raphael engagement-guard traffic list|import <file>|export`,
  `raphael engagement-guard traffic replay <id> [--method M] [--url U] [--header K=V] [--body B]`,
  `raphael engagement-guard report`, `raphael engagement-guard coverage`.
- Recording proxy: `raphael engagement-guard proxy --port 8788` is a forward proxy that records
  every forwarded HTTP exchange (`proxy capture`) and intercepts HTTPS `CONNECT` traffic
  (`tls proxy capture`). On first TLS use it creates a local CA under
  `<raphael home>/engagement-guard/ca/` (`ca.crt`, `ca.key`, mode 0600) and mints per-host leaf
  certificates (cached under `ca/hosts/`). Trust `ca.crt` on the client (or pass an SSL context
  loading it) to capture HTTPS. `CONNECT` returns 501 only when `cryptography` is unavailable.
  TLS capture handles one request per tunnel and answers `Connection: close`.

State is JSON under `<raphael home>/engagement-guard/traffic.json`.

## Known limits

- Governor state is per process (in memory): restarting resets buckets and backoff windows.
- Bare hostnames are only extracted from `terminal` commands; use URLs elsewhere.
- Target extraction is textual heuristic; a host assembled inside a script or resolved by a local
  resolver is not seen by the gate.
- Installing the recording CA into a client or OS trust store is a manual step; anyone who trusts
  that CA can be intercepted by the proxy — keep `ca.key` private and remove the trust when the
  engagement ends. No browser capture extension is shipped; use HAR import instead.
- The TLS proxy terminates one request per CONNECT tunnel; clients that need keep-alive or HTTP/2
  inside the tunnel reconnect per request.
- Stores are local JSON files (`encrypt_at_rest: true` wraps them in Fernet with a 0600 key at
  `<raphael home>/engagement-guard/store.key`; when off they are plaintext). A store that cannot be
  decrypted raises instead of returning an empty default, so a missing or replaced `store.key`
  surfaces rather than silently overwriting the old data. No PostgreSQL; proof
  has to be supplied by the caller from a tool result or file.
- Asset graph and exploration nodes are the compact single-profile model: no multi-task archives,
  no ScopeSentry sync, no force-directed graph UI.
