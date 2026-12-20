# Counter-mechanism review — Gemini Neon

Reviewer: `antigravity/gemini-4-neon` (high reasoning), 2026-12-20.
Scope: `README.md`, `policies/*.json`, `scripts/run-demo.sh`, `demo/sap_saml_sp.py`,
`internal/sapshield/{programs,rules}.go`, `ebpf/http_shield.bpf.c`, transcripts, and the
production `cyberd` HTTP shield implementation.

## Verdict

Partially mitigates: **defense-in-depth containment/tripwire against unmodified plaintext
HTTP/1.x traffic**, not a standalone virtual patch. It sits at L3/L4 socket delivery on the
attached cgroup and drops packets whose first segment begins with an exact ASCII LPM match.
It does not fix signature verification, cannot see TLS/HTTP2, does not cover SAML-enabled ICF
services outside `/sap/saml2/`, and has HTTP/TCP parser-differential bypasses.

## Blocking findings (addressed)

1. **Evasion bypasses vs virtual-patch framing** — case-sensitive LPM vs case-insensitive SAP
   ICF routing; `//`, `/./`, `..`, percent-encoding, absolute-form; TCP segmentation/pipelining;
   IPv6 extension headers; `<10B` payload pass. Fixed by removing virtual-patch framing and
   documenting these limits; recommends pairing with a normalizing proxy/Web Dispatcher.
2. **Real SAP cgroup/process mapping** — ICM (`icman`) owns the HTTP listener (not
   `disp+work`); systemd SAP instances commonly live in `/SAP.slice/SAP<SID>_<NR>.service`;
   production `cyberd` currently hardcodes `unit:` to `/system.slice/<unit>`. Fixed README/blog
   guidance to target `icman`, cover PAS/AAS/ASCS/Message Server/Web Dispatcher, and use an
   explicit `cgroup` on systemd SAP hosts until unit resolution is fixed.
3. **Telemetry/detection accuracy** — standalone event has IPv4 source + dst port + prefix, no
   source port and no IPv6 source; production `cyberd` adds source port + 384-byte HTTP head,
   still no IPv6 source. Usernames are in the SAML body, not the request line. Fixed README/blog
   and made the log detector case-insensitive with X-Forwarded-For source preference.
4. **Case-sensitive log detector** — fixed (`path.lower()`, uppercase path in selftest).

## Important caveats (documented)

- Other SAML-enabled ICF services (e.g. `/sap/bc/ui2/flp`, WebGUI, OData) can accept forged
  SAML; cannot block Fiori without breaking it — patch or disable SAML logon on those SICF nodes.
- Web Dispatcher → ICM TLS re-encryption (`wdisp/ssl_encrypt`) hides the request line.
- ACS-only narrow template is a lab comparison; it breaks legitimate SSO while leaving metadata,
  SLO, and non-POST bindings exposed. Recommend broad `/sap/saml2/` for non-SAML systems.
- Silent `SK_DROP` hangs upstream proxies/health checks and produces TCP retransmit bursts
  (3 dropped requests yielded 16 drop events in the lab); avoid health probes on blocked paths.
- Production LPM map is keyed by `(dst_port, prefix)` only; omitting `http_ports` uses wildcard
  port 0 across all shielded cgroups on the host. Always set explicit `http_ports`.
- Source IP is the immediate TCP peer (proxy address); use XFF/proxy logs for real clients.
- Method-agnostic path expansion covers GET/POST/PUT/PATCH/DELETE only; HEAD/OPTIONS omitted.
- Stale HTTP cgroup link after a unit restart while reporting active remains a known gap.

## Nice-to-have (addressed where practical)

- Reject overlong prefixes instead of silent truncation in standalone `rules.go` (fixed).
- Pass explicit port in `run-demo.sh` rules (fixed).
- Clarify `"fixes"` is a Helix Cyber catalog tag, not a claim of patching (fixed).
- Include HEAD/OPTIONS in method-agnostic expansion: still a known gap (production and
  standalone), documented.
