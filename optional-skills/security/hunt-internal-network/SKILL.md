---
name: hunt-internal-network
description: "Pentest internal networks: AD, lateral movement, shares."
version: 1.0.0
author: Raphael
license: Apache-2.0
platforms: [linux, macos, windows]
metadata:
  raphael:
    tags: [pentest, internal, active-directory, lateral-movement]
    category: security
---

# Hunt Internal Network Skill

Corporate networks connect workstations, domain controllers, file servers, business applications, and management infrastructure — the useful attack paths cross these roles. A printer exposes a service account, a readable deployment share contains credentials, or a database link reaches a restricted server. Discover the services, identify the principal behind each connection, and prove the access that follows.

Run it from an authorized office LAN, corporate VPN, jump host, or internal foothold. For scoped credential testing with lockout controls, pair with `hunt-weak-passwords`; route confirmed identity leads into dedicated AD tooling (BloodHound CE, Certipy, Impacket) for Kerberos, AD CS, relay, and domain escalation. Full pack: references/internal_network.md.

## When to Use

- Authorized internal engagement: office LAN, VPN segment, or jump-host vantage
- Post-foothold discovery of hosts, shares, management planes, and trust paths
- Segmentation testing between employee, server, management, guest, and VPN zones
- Do not use `enterprise-vpn-attack` for this — that skill stops at the VPN appliance perimeter; this one starts inside

## Prerequisites

- Written scope: address ranges, exclusions, source zones, identities, operational limits (rate, time windows)
- Supplied credentials (domain user at minimum) and the approved internal resolver list
- Scanning tools on the vantage host: `nmap`, `naabu`, `httpx`, `smbclient`, `ldapsearch`, `snmpget`, `rpcinfo`, `showmount`, `rsync`, `tcpdump` — check with `terminal`; Kali packages: `smbclient`, `ldap-utils`, `netexec`, `snmp`, `nfs-common`, `rpcbind`, `rsync`, `tcpdump`
- A `recon/` output directory with per-phase, per-vantage output prefixes
- One known-reachable service to validate the network path before interpreting empty results

## How to Run

1. **Establish the actual network path.** Inspect the scanner's namespace — container or VPN vantage may not see the operator's network:
   ```
   ip -br address; ip route; cat /etc/resolv.conf; nmap --iflist
   ip route get <authorized-target-ip>
   ```
   A TCP SOCKS proxy gives no UDP/ICMP/broadcast; a relayed SMB session is not a tunnel.
2. **Find hosts without depending on ping.** Start with inventories, routes, and internal DNS. Query SRV records `_ldap._tcp.dc._msdcs.<domain>` and `_kerberos._tcp.<domain>`. With a domain account, enumerate computer objects and SPNs (`MSSQLSvc/host:port` reveals SQL on unusual ports). Keep silent supplied assets in the coverage plan.
3. **Staged port discovery** (numeric target + exclusion files, restricted `recon/` dir):
   ```
   nmap -sL -n -iL scope-v4.txt --excludefile excluded-v4.txt -oN recon/targets-v4.txt
   sudo nmap -sn -n -PE -PS22,80,443,445,3389 -PA80,443 -iL scope-v4.txt \
     --excludefile excluded-v4.txt --max-rate 100 --host-timeout 60s --reason -oA recon/discovery-v4
   nmap -sT -Pn -n --top-ports 1000 -iL selected-v4.txt --excludefile excluded-v4.txt \
     --max-rate 100 --host-timeout 3m --reason -oA recon/tcp-initial-v4
   sudo nmap -sU -Pn -n -p 53,111,123,161,500,623,1434,4500 -iL selected-v4.txt \
     --excludefile excluded-v4.txt --max-rate 20 --host-timeout 3m --reason -oA recon/udp-selected-v4
   ```
   Full TCP coverage (`-p 1-65535`) needs recalculated deadlines or split batches — at 100 probes/s one host needs ≥656s. UDP `open|filtered` needs a protocol query before claiming a listener.
4. **Identify services** per host, preserving `(address, transport, port, hostname, source vantage, time)`:
   ```
   nmap -sT -Pn -n -sV --version-light -p <observed-ports> --host-timeout 3m --reason -oA recon/services-host <authorized-ip>
   ```
   Inspect unmatched fingerprints before dropping an `unknown`; Nmap `service method="table"` is a port guess, not identification. Choose NSE scripts deliberately — `-sC`/`-A` are not substitutes.
5. **Investigate trust paths** — SMB shares, LDAP/SPNs, SCCM, NFS/rsync, printers/SNMP, databases and linked servers, internal web/management planes (full commands in references/internal_network.md).
6. **Test segmentation and lateral paths** — record source zone, destination, port, expected policy, observed result, evidence. Prove every chain transition: `identity/vantage → service → weakness → capability → next boundary`.
7. **Close coverage** — reconcile every selected target/endpoint with completed results or an explicit gap; record findings in `./pentest-findings/findings.json` (see Verification).

## Quick Reference

| Surface | Command |
|---|---|
| SMB protocol/signing | `nmap -sT -Pn -n -p 445 --script smb-protocols,smb2-security-mode <ip>` |
| Share list | `timeout 30s smbclient -L <fqdn> -I <ip> -U 'DOMAIN/user' -t 5` |
| RootDSE metadata | `ldapsearch -LLL -x -H ldap://<dc> -b '' -s base '(objectClass=*)' defaultNamingContext dnsHostName` |
| SQL SPNs | `ldapsearch ... '(servicePrincipalName=MSSQLSvc/*)' sAMAccountName servicePrincipalName` |
| NFS exports | `timeout 10s showmount -e <ip>`; `rpcinfo -s <ip>` |
| rsync modules | `rsync --list-only --contimeout=5 --timeout=5 rsync://<host>/` |
| SNMP identity | `snmpget -t 2 -r 1 -On <ip> .1.3.6.1.2.1.1.1.0 .1.3.6.1.2.1.1.5.0` |
| Internal HTTP sweep | `httpx -l web-endpoints.txt -r resolvers.txt -allow scope.txt -deny excluded.txt -sc -title -server -j` |
| Pinned host probe | `curl --noproxy '*' --resolve 'app.test:8443:192.0.2.10' --max-redirs 0 https://app.test:8443/` |

## Procedure

- **SMB shares and Windows management.** Check share visibility, directory listing, file read, and file write as separate permissions (share + filesystem ACLs both apply). Trace exposed credentials to the intended service and effective rights — SMB auth does not establish local admin, WinRM/RDP logon, or domain privilege. Validate write access with an isolated canary and cleanup. Signing support differs from enforcement; a relay hypothesis needs source identity, destination protections, patch state, and a useful relayed action.
- **Directory and identity infrastructure.** Establish domain names, resolver, time sync, bind identity, and transport protections before identity testing. LDAP signing, TLS, channel binding, and client policy are distinct. Route SPNs, AD CS endpoints, delegation, ACLs, and group relationships into the AD workflow; a candidate graph edge is not proven access.
- **SCCM/deployment infrastructure.** Find management points via `(objectClass=mSSMSManagementPoint)`; correlate `SMS_SITE`, `SMS_DP$`, `SCCMContentLib$`, `REMINST` shares. Blocked SMB does not protect distribution-point HTTP content. For authorized PXE testing, inspect media variables/policies without booting a task sequence. Distinguish network-access, domain-join, and task-sequence accounts; validate recovered identities against their intended service.
- **NFS, rsync, legacy Unix.** Advertisement is not permission: distinguish export/module listing from read/write, UID mapping, root squashing, execution consequences. A readable rsync module is not automatically writable or RCE.
- **Printers, SNMP, voice.** Test each management surface independently (web, VNC, SNMP, provisioning). SNMP read does not prove write; avoid unrestricted walks (extension OIDs can execute commands on read). Trace scan-to-folder/LDAP and phone-provisioning identities to their actual permissions.
- **Databases and existing service trust.** Query the current identity first: SQL Server `SELECT SYSTEM_USER, USER_NAME();` and `sys.servers WHERE is_linked = 1`. Link visibility, data access, and RPC-out are separate capabilities. Do not create links or enable `xp_cmdshell` to discover topology.
- **Internal web/management planes.** Probe every address/port from service evidence with pinned address + Host/SNI. An intercepting proxy's exported variables break internal scope enforcement — bypass locally with `NO_PROXY='*'`/`--noproxy '*'`, or enforce scope at the proxy itself. Prioritize CI/CD, monitoring, backup, hypervisors, BMCs, artifact stores.

## Pitfalls

- Interpreting ping failure or an interrupted empty scan as "no hosts" — a silent probe must not erase a supplied asset
- Reading `-Pn` host-up counts as responses, or process success as complete per-host coverage (check XML completion, `timedout` attributes, stderr)
- Calling UDP `open|filtered` a confirmed service
- Treating share/export names as file access, or auth success as administrative rights
- Reading anonymous LDAP RootDSE as anonymous directory access
- Treating signing support as enforcement, or an unchecked relay prerequisite as a working chain
- Extrapolating one blocked port into an entire VLAN boundary — test IPv4/IPv6, transports, and directions separately
- Stale DNS/SPNs, split-DNS answers, or container route overlap attributed to the target network

## Verification

- Preserve target/exclusion lists, exact commands, versions, timestamps, source vantage, identities, raw XML/JSONL, process exits, host timeouts. Protect credential artifacts; redact report examples.
- Distinguish confirmed vulnerability, exposed service, unvalidated hypothesis, completed negative check, and unassessed coverage.
- For a CVE: establish affected build/configuration and reachable functionality, accounting for vendor backports — a banner match is not exploitation evidence.
- For a finding: show the exact action/data/privilege obtained and the control that breaks the path. Group shared root causes without losing per-host evidence.

Record findings in `./pentest-findings/findings.json`:

```json
{"id": "int-001", "title": "Deployment share readable by domain users exposes SA credentials", "severity": "high", "target": "10.0.20.15", "endpoint": "smb://file01/deploy$", "vuln_class": "internal-share-credential-exposure", "evidence": "connection string with SA password in deploy.ps1", "reproduction": "smbclient //file01/deploy$ -U 'DOMAIN/user' -c 'get deploy.ps1'", "remediation": "restrict share ACL, rotate the credential, move secrets to a vault"}
```
