---
name: hunt-weak-passwords
description: Find default, weak, and reused credentials on targets.
version: 1.0.0
author: Raphael
license: Apache-2.0
platforms: [linux, macos, windows]
metadata:
  raphael:
    tags: [pentest, passwords, brute-force, defaults]
    category: security
---

# Hunt Weak Passwords Skill

Weak or default credentials remain one of the most prevalent high-impact vulnerabilities. This skill covers systematic detection: dictionary attacks, credential stuffing, system-generated password prediction, and service-level brute force. The highest impact usually comes from default credentials, password spraying, and stuffing — not exhaustive brute force. For rate-limit states, OTP brute, token entropy, and IP-rotation bypass depth, pair with `hunt-brute-force`.

## When to Use

- Login portals, admin panels, or service ports (SSH 22, FTP 21, Telnet 23, SMB 445, RDP 3389, MySQL 3306, PostgreSQL 5432, Redis 6379, MongoDB 27017) reachable in scope
- Fresh deployment, appliance, or IoT surface that may still run vendor defaults
- Registration/reset flows with weak or absent password policy
- Credentials from a breach corpus matching the target's domain

## Prerequisites

- Written authorization that names credential testing and lockout tolerances (attempts per user, pacing, IP rotation rules)
- Targeted wordlists — none ship by default; download into a workspace `wordlists/` dir at runtime: common passwords (e.g. `rockyou.txt`), SecLists `Passwords/` and `Passwords/Default-Credentials/` from https://github.com/danielmiessler/SecLists, breach-compilation subsets filtered to the target
- `ffuf` and `nmap` on PATH (check with `terminal`); `hydra` optional for non-HTTP spray
- Baseline failed-login response (status + body) for success discrimination

## How to Run

1. **Identify authentication endpoints.** `/login`, `/signin`, `/api/login`, `/api/v1/token`, `/oauth/token`, GraphQL login mutations, admin panels (`/admin`, `/console`), plus service ports. Mobile apps often expose extra endpoints.
2. **Determine the mechanism.** Form POST vs Basic vs bearer/JWT password grant vs API key; multi-step (username first); CAPTCHA presence; rate-limit indicators (429, lockout messages, delays).
3. **Enumerate valid usernames first** — brute-forcing without valid users is wasted traffic: error-message differentiation, registration availability checks, reset-flow leakage, common patterns (`admin`, `root`, `service`, `dev`, `ops`), email-format derivation from the company domain.
4. **Try defaults before wordlists.** Vendor defaults (`admin/admin`, `tomcat/tomcat`, `postgres/postgres`, `root/(empty)`), framework defaults, device defaults — the full matrix is in references/weak_password_detection.md.
5. **Password spray before targeted brute.** One likely password across many users, at hard-capped attempts per user, serially paced. Multi-brand patterns: `<Brand>@<Year>`, `<Brand>@123`, `Welcome@<Year>`, `<City>@<Year>`, `<EmployeeID>`.
6. **Stuff with breach corpora** filtered to the target's domain; test email:password pairs where the email matches the domain.
7. **Service-level brute** where no HTTP login exists:
   ```
   nmap -p 22 --script ssh-brute --script-args userdb=users.txt,passdb=passwords.txt target.com
   ```
8. **Record** every confirmed login in `./pentest-findings/findings.json` (see Verification).

## Quick Reference

| Goal | Command |
|---|---|
| Web login brute | `ffuf -w users.txt:USER -w passwords.txt:PASS -u https://target/login -X POST -d "username=USER&password=PASS" -fr "Invalid"` |
| JSON login | same with `-H 'Content-Type: application/json'` and a JSON `-d` payload |
| SSH brute | `nmap -p 22 --script ssh-brute --script-args userdb=users.txt,passdb=passwords.txt target` |
| Other services | `ftp-brute`, `smb-brute`, `telnet-brute`, `mysql-brute`, `pgsql-brute`, `mongodb-brute`, `redis-brute`, `http-brute`, `http-form-brute` |
| GraphQL batching | login mutation with array inputs tests many creds per request |
| OAuth password grant | POST `grant_type=password` with weak credentials to `/token` |

## Procedure

1. **Classify the defense before brute-forcing.** After 3–5 failures, check for 429s, lockout messages, CAPTCHA, or latency shifts. Absence of any of these is itself the vulnerability. Note: `hunt-brute-force` owns the four-state classification (hard lockout / soft IP throttle / CAPTCHA / silent shadow-throttle) — use it before claiming "no rate limit".
2. **Default and hardcoded credentials.** Vendor defaults, application frameworks, IoT/router/camera defaults, database defaults, cloud defaults, and values hardcoded in source, configs, or documentation. Check staging and dev environments — defaults survive there longest.
3. **Weak password policy analysis** (when NIST SP 800-63B-4 is the baseline). Minimum length: 15 for single-factor, 8 only when part of MFA; screen against breached-password lists; allow ≥64 characters; check the whole password without truncation. Missing character-class rules is NOT a weakness — the standard prohibits mandatory composition rules and periodic resets without compromise evidence.
4. **Predictable system-generated passwords.** Sequential/pattern (`Password1`, `Welcome2026!`, `CompanyName123`), time-derived, weak-PRNG generators, reset tokens doubling as short-lived passwords.
5. **Custom wordlists for the final push.** Company/product/domain components, location, season+year, keyboard walks, leet variants, breached passwords for the domain. A small content-derived list from scraping the site often beats a giant generic one.
6. **Multi-step auth bypass paths.** Username enumeration then brute on step two; session fixation between steps; direct URL access to later stages; response manipulation of verification checks.
7. **Post-login validation.** Confirm access level (admin vs user), check MFA enforcement, test credential reuse across other endpoints, staging, or related domains.

## Pitfalls

- Massive wordlists before targeted ones — alert fatigue and IP bans for negligible coverage gain
- Parallel bursts: aggressive concurrency trips IP reputation and contaminates results — pace serially with jitter, cap attempts per user
- Trusting a 429-free run as "no rate limit" — silent shadow-throttling drops valid submissions while returning 200
- Reporting different error messages as enumeration when a generic "if this email exists we sent…" message is policy, not leakage
- Ignoring lockout side effects: attacker-triggerable hard lockout is an account-DoS finding and burns your budget — cap before spraying
- Honey accounts: some logins are traps — validate the account's normal activity before claiming ATO

## Verification

1. Confirm successful login with captured credentials (session token, cookie, or JWT)
2. Verify account access level: admin vs user privileges
3. Check whether MFA is enforced post-login or can be bypassed
4. Test credential reuse across other endpoints, staging, dev, or related domains
5. Document the password-policy weakness that allowed the breach
6. False positives to rule out: honey accounts, temporary lockouts that resolve, CAPTCHA/WAF blocks that mimic failed logins, 429-instead-of-401 pacing artifacts

Record findings in `./pentest-findings/findings.json`:

```json
{"id": "weak-001", "title": "Tomcat manager with default credentials", "severity": "critical", "target": "app.example.com", "endpoint": "/manager/html", "vuln_class": "default-credentials", "evidence": "tomcat/tomcat grants full manager role; WAR deploy possible", "reproduction": "curl -u tomcat:tomcat https://app.example.com/manager/html", "remediation": "remove default account, enforce strong credentials, restrict manager access"}
```
