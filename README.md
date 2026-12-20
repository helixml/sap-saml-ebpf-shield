# SAP SAML 2.0 eBPF Shield Lab (`helixml/sap-saml-ebpf-shield`)

A stock-Linux eBPF lab and policy reference for **CVE-2026-120017 / SAP Note 3849308**: the
SAP ABAP / ABAP Platform SAML 2.0 Service Provider flaw (CVSS 10.0) that accepts forged,
unsigned SAML responses and logs the attacker in as any existing ABAP user, including `DDIC`
and `SAP*`.

**Patch first.** SAP Note 3849308 is the fix, and SAP says there is no workaround. This repo
demonstrates a **host-level containment and telemetry layer** you can put around an unpatched
ABAP workload while you patch or move the block to a reverse proxy:

> If a system does not use SAML SSO, drop requests to `/sap/saml2/` before the ABAP HTTP
> listener reads them, with a `cgroup_skb/ingress` HTTP request-path shield attached to the
> workload's cgroup. This is the same mechanism Helix Cyber Force Field (`cyberd`
> `shirudo.shield`) uses.

This is **not a virtual patch** for the SAML signature-verification bug, and it is **not a
standalone replacement for a normalizing reverse proxy / Web Dispatcher**. It matches an exact,
case-sensitive ASCII HTTP/1.x request-line prefix at the start of a TCP payload on the attached
cgroup, and it sees plaintext bytes only. An adaptive attacker who can reach the plaintext HTTP
port directly can evade it (path case/encoding/normalisation, TCP segmentation or pipelining,
HTTP/2, IPv6 extension headers; see [Limits](#why-this-is-containment-not-a-virtual-patch)).
Treat it as defense-in-depth against the observed commodity pattern and as a kernel-side
tripwire/event trail, alongside the proxy block and the patch.

The lab uses a **synthetic mock SAP SAML Service Provider** (`demo/sap_saml_sp.py`). It is not
SAP software, contains no SAP binaries or SAP exploit payload, and cannot authenticate to a real
SAP system.

## What the shield does and does not do

| | |
|---|---|
| **Does** | Drops matching plaintext HTTP/1.x request packets in the kernel before the workload reads them (`SK_DROP` from `cgroup_skb/ingress`). Observe mode records matched request-line prefixes and increments counters to a BPF ringbuf. Works on stock Linux >= 5.8 with cgroup v2, no `lsm=bpf`, no `clang`/LLVM, no restart. |
| **Does not** | Fix signature validation. Validate or inspect SAML/XML. Help when SAML SSO must keep working (dropping ACS POSTs breaks legitimate SSO too). See inside TLS that terminates inside SAP/ICM (`wdisp/ssl_encrypt`) or parse HTTP/2 binary frames. Match non-canonical path/method forms, split request lines across TCP segments, pipelined requests, or IPv6 extension headers. Capture IPv6 source addresses (IPv6 events show `ipv6`/zero source). Cover SAML-enabled ICF services whose paths you did not list (including `/sap/bc/ui2/flp`, WebGUI, OData). Prevent post-logon actions if an attacker gets in another way. |
| **Use it for** | Host-level containment and kernel telemetry for the observed `/sap/saml2/` pattern on systems that do not use SAML SSO, and as an observe-mode tripwire while patching. Pair it with the Web Dispatcher/reverse-proxy block; do not present it as the fix or as an adaptive-attacker boundary. |

## Quickstart (real kernel demo)

Prerequisites: Linux >= 5.8 with cgroup v2 at `/sys/fs/cgroup`, Go 1.23+, Python 3, root
(`CAP_BPF` + `CAP_NET_ADMIN`). Tested on Ubuntu kernel 6.17 without `lsm=bpf`.

```bash
go test ./...                              # unprivileged unit tests
sudo -E env "PATH=$PATH" go test -v ./...  # real-kernel verifier + loopback tests
sudo -E env "PATH=$PATH" ./scripts/run-demo.sh
```

`run-demo.sh` builds the pure-Go `sap-shield` binary, starts the mock SP inside a temporary
cgroup, and runs four phases without restarting the server. The script passes an explicit port in
its rules (like the policy templates) rather than the wildcard port:

1. **Before shield** — metadata GET, Fiori GET, and forged unsigned ACS POSTs for `DDIC` and
   `SAP*` all return HTTP 200. The mock SP logs `AUTH_BYPASS ... signature_verified=false`.
2. **Observe mode** (`18080:/sap/saml2/`) — the attack still succeeds, but the kernel records
   the metadata GET and both ACS POSTs with IPv4 source, destination port, and request-line
   prefix.
3. **Enforce, ACS-only** (`18080:POST /sap/saml2/sp/acs/`) — ACS POSTs are dropped in the
   kernel (userspace sees `acs_posts: 0`, `dangerous_hits: 0`); metadata GET still returns 200.
   This narrow variant is a lab comparison; it still breaks legitimate SAML SSO while leaving
   metadata/SLO and other bindings exposed, so it is rarely what you want in production.
4. **Enforce, advisory broad block** (`18080:/sap/saml2/`) — metadata GET and ACS POSTs both
   drop; the benign Fiori `/sap/bc/ui2/flp` request still returns 200. Recommended broad rule
   for a system that does not use SAML SSO.

Real captured output from the 2026-12-20 run (`research/standalone-demo-transcript.txt`):

```text
=== BEFORE SHIELD
  [before] GET  /sap/saml2/sp/metadata?sap-client=001 -> 200
  [before] GET  /sap/bc/ui2/flp?sap-client=001       -> 200
  [before] POST /sap/saml2/sp/acs/001 (DDIC, unsigned) -> 200
  [before] POST /sap/saml2/sp/acs/001 (SAP*, unsigned) -> 200
  userspace /_stats: {"acs_posts": 2, "auth_bypasses": 2, ... "dangerous_hits": 2, ...}
  mock SP log:
    [sap-lab] AUTH_BYPASS client=001 user=DDIC signature_verified=false (unsigned assertion accepted)
    [sap-lab] AUTH_BYPASS client=001 user=SAP* signature_verified=false (unsigned assertion accepted)

=== OBSERVE MODE (/sap/saml2/)
  userspace /_stats: {"acs_posts": 2, "auth_bypasses": 2, ... "dangerous_hits": 2, ...}
  kernel ringbuf events (unique request lines; TCP retransmits repeat them) + counters:
    [OBSERVE HIT] 127.0.0.1 -> :18080 "GET /sap/saml2/sp/metadata?sap-client=001 HT"
    [OBSERVE HIT] 127.0.0.1 -> :18080 "POST /sap/saml2/sp/acs/001 HTTP/1.1"
    BPF summary: http_allowed=2 http_blocked=0 http_observed=3 ...

=== ENFORCE (narrow POST /sap/saml2/sp/acs/)
  [acs-only] GET  /sap/saml2/sp/metadata?sap-client=001 -> 200
  [acs-only] GET  /sap/bc/ui2/flp?sap-client=001       -> 200
  [acs-only] POST /sap/saml2/sp/acs/001 (DDIC, unsigned) -> DROPPED
  [acs-only] POST /sap/saml2/sp/acs/001 (SAP*, unsigned) -> DROPPED
  userspace /_stats: {"acs_posts": 0, "auth_bypasses": 0, ... "dangerous_hits": 0, ...}
  kernel ringbuf events ...:
    [ENFORCE DROP] 127.0.0.1 -> :18080 "POST /sap/saml2/sp/acs/001 HTTP/1.1"
    BPF summary: http_allowed=3 http_blocked=7 http_observed=0 ...

=== ENFORCE (broad /sap/saml2/)
  [broad] GET  /sap/saml2/sp/metadata?sap-client=001 -> DROPPED
  [broad] GET  /sap/bc/ui2/flp?sap-client=001       -> 200
  [broad] POST /sap/saml2/sp/acs/001 (DDIC, unsigned) -> DROPPED
  [broad] POST /sap/saml2/sp/acs/001 (SAP*, unsigned) -> DROPPED
  userspace /_stats: {"acs_posts": 0, "auth_bypasses": 0, ... "dangerous_hits": 0, ...}
  BPF summary: http_allowed=2 http_blocked=16 http_observed=0 ...
```

`http_blocked` counts dropped packets, not requests: TCP retransmits of a dropped request each
produce another drop event (three dropped requests produced 16 drops in the broad phase). The
deduplicated ringbuf lines show the unique request lines. Silent `SK_DROP` also means upstream
proxies/health checks wait for a timeout rather than receiving an HTTP error; do not point
health probes at blocked paths, and watch retransmit/worker pressure on Web Dispatcher/ICM.

## How the mechanism works

`cgroup_skb/ingress` runs on every ingress `sk_buff` delivered to a socket in the attached cgroup.
The shield parses IPv4/IPv6 + TCP, reads the HTTP request line with `bpf_skb_load_bytes`, and
looks up `(dst_port, request-line prefix)` in a 52-byte `BPF_MAP_TYPE_LPM_TRIE`. A match returns
`0` (`SK_DROP`) in enforce mode, so the request never reaches userspace; observe mode returns
`1` (`SK_PASS`) and emits an event. Only `CGROUP_SKB`-safe helpers are used. The BPF bytecode is
assembled in pure Go (`internal/sapshield/programs.go`); `ebpf/http_shield.bpf.c` is the
reference C source.

**Telemetry fields differ between the standalone lab and production `cyberd`:**

- Standalone `sap-shield` event: IPv4 source address, destination port, request-line prefix
  (48 bytes in the ringbuf record), cgroup ID. It does **not** capture source port or IPv6
  source address.
- Production `cyberd` `shirudo.shield` event: IPv4 source address, source port, destination
  port, request-line prefix, and up to 384 bytes of raw HTTP request head for the matched
  packet. It also does not capture IPv6 source addresses. If you terminate TLS at a proxy, the
  kernel source IP is the proxy's; parse `X-Forwarded-For` from the captured head/proxy logs.

The production Helix Cyber equivalent is a `shirudo.shield` policy:

```json
{
  "shield_id": "cve-2026-120017-sap-saml-block",
  "package": "sap-abap",
  "fixes": ["CVE-2026-120017"],
  "mode": "enforce",
  "target": "stock_ebpf",
  "hook": "cgroup_skb/ingress",
  "unit": "sap-lab.service",
  "http_ports": [18080],
  "http_deny_paths": ["/sap/saml2/"]
}
```

`fixes` is a Helix Cyber catalog metadata tag; it does not mean the shield patches the CVE.
All three templates in `policies/` compile with the production Shirudo policy compiler
(`shirudo.CompileShield`) and were also run through the production `cyberd` `EBPFAdapter` +
signed-bundle path on a real kernel. See `research/production-cyberd-lab-transcript.txt`:

```text
=== PHASE C — shirudo.shield ENFORCE (/sap/saml2/)
  hook: ebpf_http_skb    active    mode=enforce  target=/system.slice/sap-saml-lab.service
  GET  /sap/saml2/sp/metadata?sap-client=001 -> DROPPED (request dropped in kernel, never reached SP)
  GET  /sap/bc/ui2/flp?sap-client=001       -> HTTP 200
  POST /sap/saml2/sp/acs/001 (DDIC unsigned) -> DROPPED
  POST /sap/saml2/sp/acs/001 (SAP* unsigned) -> DROPPED
  SP /_stats: {"acs_posts":0,"auth_bypasses":0,"dangerous_hits":0,...}
```

### Policy for a real SAP system

1. **Target the ICM HTTP listener, not `disp+work`.** In AS ABAP, the HTTP listener is ICM
   (`icman`); `disp+work` is the ABAP work process. The Message Server (`ms`) also has its own
   HTTP port. Cover every application-server instance (PAS/AAS), ASCS, and any Web Dispatcher
   HTTP listener that should be in scope.
2. **Use the right cgroup selector.** On systemd-managed SAP hosts (e.g. SAP Note 3139184),
   services commonly live under `/SAP.slice/SAP<SID>_<NR>.service`, **not `/system.slice/`**.
   Production `cyberd` currently hardcodes `unit:` to `/system.slice/<unit>`; until that
   resolves unit paths properly, set an explicit `cgroup` (for example
   `"cgroup": "/SAP.slice/SAP<SID>_<NR>.service"`) or Kubernetes pod selectors. The
   `"unit": "sap-lab.service"` in the templates is for the lab only.
3. **Set `http_ports` explicitly.** The production LPM map is keyed only by
   `(dst_port, prefix)` with no cgroup ID, and omitting `http_ports` installs wildcard port `0`,
   which affects every cgroup attached to the HTTP shield on that host. Set the plaintext HTTP
   port the ABAP server receives after Web Dispatcher/reverse-proxy TLS termination (verify your
   port; 18080 is only the lab default).
4. **Watch TLS placement.** If Web Dispatcher re-encrypts to ICM (`wdisp/ssl_encrypt`) or TLS
   terminates inside SAP/ICM, the kernel sees ciphertext and cannot match the request line.
   Terminate TLS at the proxy and attach on the plaintext backend, or block at the proxy.
5. **Start in observe, then enforce.** Check which paths your legitimate traffic uses, then
   switch to enforce. Add every other SAML-enabled ICF service path you use; `/sap/saml2/`
   covers the observed metadata and ACS endpoints, not a custom ICF path configured with SAML
   logon. Do **not** block `/sap/bc/ui2/flp` to stop SAML there — that breaks Fiori; disable
   SAML logon on those SICF nodes or patch.
6. **If the protected unit restarts, re-apply/verify the HTTP shield.** A known `cyberd` issue
   keeps the HTTP link bound to the old cgroup after a unit restart while still reporting
   active. Confirm `http_blocked` increments with a test request.

The method-agnostic bare path expands to `GET`, `POST`, `PUT`, `PATCH`, `DELETE` only; `HEAD`
and `OPTIONS` are not included. For a system that **does** use SAML SSO, blocking `/sap/saml2/`
or all ACS POSTs breaks legitimate logins. Patch; use observe mode or proxy source restrictions
until the patch is deployed.

## Why this is containment, not a virtual patch

The parser matches an exact, case-sensitive ASCII prefix at offset 0 of a TCP payload; it does
not normalize HTTP or reassemble streams. The following either evade it or are outside its
scope, and are why it must be paired with a normalizing reverse proxy/Web Dispatcher and the
patch:

- **Path/method forms:** SAP ICF URL routing is case-insensitive (`/SAP/saml2/...`),
  while the LPM match is case-sensitive. `//sap/saml2/...`, `/./sap/saml2/...`,
  `/sap/bc/../saml2/...`, percent-encoding (`/%73ap/saml2/...`), and RFC 9112 absolute-form
  request targets are not matched.
- **TCP framing:** a request line split across segments (the shield tries 46/24/10-byte loads),
  or a second request pipelined mid-segment after a benign request, is not matched. SYN/ACK/FIN
  packets pass as normal.
- **HTTP/2 and TLS-inside-SAP:** binary HTTP/2 frames and ciphertext from ICM-terminated TLS are
  not parsed. HTTP/2 on the plaintext backend is also opaque to this parser.
- **IPv6 extension headers:** only plain IPv4/IPv6 TCP headers are handled; IPv6 extension
  headers cause the packet to pass.
- **Other SAML-enabled ICF services:** any ICF path with SAML logon can accept a forged
  response, including Fiori (`/sap/bc/ui2/flp`), WebGUI, and OData services. They have to be
  handled by patching or disabling SAML logon on those nodes; some cannot be blanket-blocked.
- **IPv6 source attribution:** IPv6 source addresses are not captured (events show `ipv6`); the
  IPv4 source is only the immediate TCP peer, i.e. the proxy when one is in front.

## Detection

The kernel ringbuf gives you the observed HTTP-side indicators without waiting for log shipping:
metadata `GET /sap/saml2/sp/metadata` followed by ACS POSTs from the same source, and bursts of
POSTs to `/sap/saml2/sp/acs/...`. Usernames (`DDIC`, `SAP*`) are in the SAML assertion body, not
the request line; read them from SAP's Security Audit Log (or from proxy body logs if you log
them). Also check the SAP Security Audit Log for successful SAML logons as `DDIC`, `SAP*`, or
other privileged users from unexpected networks, and for new users / role changes / unexpected
RFC or web-service calls afterwards.

`scripts/detect_sap_saml_log.py` scans ICM / Web Dispatcher / proxy access logs (or
export-style SAL lines with `user=...`) for:

- `GET /sap/saml2/sp/metadata...` followed by `POST /sap/saml2/sp/acs/...` from the same source;
- bursts of SAML POSTs from one source;
- many distinct usernames in SAML POSTs from one source.

Path matching is case-insensitive in the script. Source parsing prefers an
`X-Forwarded-For`/`xff` field when present, otherwise the first IP token; behind a proxy without
XFF, all clients collapse to the proxy address.

```bash
python3 scripts/detect_sap_saml_log.py --selftest
python3 scripts/detect_sap_saml_log.py /var/log/sap/icm/access.log
```

If a system was internet-reachable and unpatched since 10 November 2026, do a compromise
assessment, not just a patch.

## Repo layout

- `demo/sap_saml_sp.py` — synthetic vulnerable SAP SAML SP mock (lab only).
- `scripts/run-demo.sh` — before/observe/enforce real-kernel demo.
- `scripts/detect_sap_saml_log.py` — log triage for the advisory's HTTP indicators.
- `policies/` — `shirudo.shield` JSON templates (observe, ACS-only enforce, broad enforce).
- `cmd/sap-shield/`, `internal/sapshield/` — pure-Go eBPF HTTP path shield (no clang/LLVM).
- `ebpf/` — reference C BPF sources.
- `research/` — captured lab transcripts and the Gemini Neon counter-mechanism review notes.

## Rollout order

1. Patch with SAP Note 3849308; check the note for affected support packages (`SAP_BASIS` 702,
   731, 740, 750 onward per the advisory).
2. If the system does not use SAML SSO, block `/sap/saml2/` at Web Dispatcher / reverse proxy
   and/or apply the in-kernel `shirudo.shield` policy in observe → enforce mode as defense in
   depth. Patch remains the fix.
3. Lock `DDIC` and `SAP*` or give them strong, unused passwords; do not use them day to day.
4. Investigate internet-reachable unpatched systems since 10 November 2026; review audit logs
   and lateral movement. US federal KEV due date per the advisory: 19 December 2026.

## Counter-mechanism review

The counter mechanism, policy templates, telemetry claims, and operational limits were reviewed
by **Gemini Neon** (`antigravity/gemini-4-neon`, high reasoning) on 2026-12-20. Findings
incorporated include removing "virtual patch" framing, correcting the SAP ICM/`icman` and
`/SAP.slice` cgroup mapping, correcting telemetry fields (no standalone source port, no IPv6
source), case-insensitive log detection, narrowing guidance, `SK_DROP` operational impact,
explicit-port rules, and the parser-differential/TLS/HTTP2 limits above.

## License and attribution

Apache-2.0. The pure-Go eBPF HTTP shield builder is derived from HelixML's
[`ebpf-ai-shield-demo`](https://github.com/helixml/ebpf-ai-shield-demo) (same org, Apache-2.0)
and adapted for the SAP SAML lab.
