#!/usr/bin/env bash
set -euo pipefail

# End-to-end lab demo: Helix Cyber-style cgroup_skb/ingress HTTP path shield
# against the CVE-2026-120017 (SAP SAML 2.0 Service Provider) attack pattern.
#
# Runs a synthetic SAP SAML SP inside a temporary cgroup v2 subtree, proves the
# forged unsigned SAML POST reaches userspace before shielding, then attaches
# the eBPF shield with no server restart and proves the request is dropped in
# the kernel while normal business traffic still returns 200.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CGROUP_DIR="${CGROUP_DIR:-/sys/fs/cgroup/sap-saml-demo}"
PORT="${SAP_LAB_PORT:-18080}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run-demo.sh requires root (CAP_BPF + CAP_NET_ADMIN). Try: sudo $0" >&2
  exit 1
fi

if [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
  echo "error: cgroup v2 is required at /sys/fs/cgroup" >&2
  exit 1
fi

if command -v ss >/dev/null 2>&1 && ss -ltn 2>/dev/null | grep -q ":${PORT} "; then
  echo "error: TCP port ${PORT} is already in use; set SAP_LAB_PORT to a free port" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
SHIELD_BIN="${SAP_SHIELD_BIN:-${TMP_DIR}/sap-shield}"
SHIELD_LOG="${TMP_DIR}/sap-shield.log"
READY_FILE="${TMP_DIR}/sap-shield.ready"
SP_LOG="${TMP_DIR}/sap-sp.log"

SP_PID=""
SHIELD_PID=""

stop_shield() {
  if [[ -n "${SHIELD_PID}" ]] && kill -0 "${SHIELD_PID}" 2>/dev/null; then
    kill -INT "${SHIELD_PID}" 2>/dev/null || true
    wait "${SHIELD_PID}" 2>/dev/null || true
    SHIELD_PID=""
  fi
}

cleanup() {
  set +e
  stop_shield
  if [[ -n "${SP_PID}" ]] && kill -0 "${SP_PID}" 2>/dev/null; then
    kill -TERM "${SP_PID}" 2>/dev/null || true
    wait "${SP_PID}" 2>/dev/null || true
  fi
  if [[ -d "${CGROUP_DIR}" ]]; then
    rmdir "${CGROUP_DIR}" 2>/dev/null || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

banner() {
  printf '\n========================================================================\n'
  printf '%s\n' "$1"
  printf '========================================================================\n'
}

http_code() {
  local method="$1"
  local url="$2"
  local max_time="$3"
  local content_type="${4:-}"
  local data="${5:-}"
  local code
  if [[ -n "${data}" ]]; then
    code="$(curl -sS --max-time "${max_time}" -o /dev/null -w '%{http_code}' \
      -X "${method}" -H "Content-Type: ${content_type}" -d "${data}" "${url}" 2>/dev/null || true)"
  else
    code="$(curl -sS --max-time "${max_time}" -o /dev/null -w '%{http_code}' \
      -X "${method}" "${url}" 2>/dev/null || true)"
  fi
  if [[ "${code}" == "000" || -z "${code}" ]]; then
    echo "DROPPED"
  else
    echo "${code}"
  fi
}

assert_eq() {
  local label="$1"
  local got="$2"
  local want="$3"
  if [[ "${got}" != "${want}" ]]; then
    echo "FAIL: ${label}: got '${got}', want '${want}'" >&2
    exit 1
  fi
}

# Build a synthetic unsigned assertion for the local lab mock only. It has no
# SAP-specific signing material and cannot authenticate to any real SAP system.
forged_body() {
  local user="$1"
  python3 - "$user" <<'PY'
import base64, sys, urllib.parse
user = sys.argv[1]
xml = f'''<?xml version="1.0" encoding="UTF-8"?>
<!-- LAB-ONLY synthetic unsigned assertion for demo/sap_saml_sp.py. Not a real SAP payload. -->
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="lab-response" Version="2.0">
  <saml:Assertion ID="lab-assertion" Version="2.0" IssueInstant="2026-12-20T00:00:00Z">
    <saml:Subject><saml:NameID>{user}</saml:NameID></saml:Subject>
  </saml:Assertion>
</samlp:Response>'''
print(urllib.parse.urlencode({"SAMLResponse": base64.b64encode(xml.encode()).decode()}))
PY
}

wait_ready() {
  local i
  for i in $(seq 1 50); do
    if [[ -f "${READY_FILE}" ]]; then
      return 0
    fi
    if ! kill -0 "${SHIELD_PID}" 2>/dev/null; then
      echo "error: sap-shield exited prematurely:" >&2
      cat "${SHIELD_LOG}" >&2
      exit 1
    fi
    sleep 0.1
  done
  echo "error: timed out waiting for sap-shield to attach" >&2
  cat "${SHIELD_LOG}" >&2
  exit 1
}

start_shield() {
  local mode="$1"
  shift
  : > "${SHIELD_LOG}"
  rm -f "${READY_FILE}"
  "${SHIELD_BIN}" --cgroup "${CGROUP_DIR}" --mode "${mode}" "$@" --ready-file "${READY_FILE}" \
    >"${SHIELD_LOG}" 2>&1 &
  SHIELD_PID=$!
  wait_ready
}

show_shield_log() {
  echo "  kernel ringbuf events (unique request lines; TCP retransmits repeat them) + counters:"
  grep -E '^\[|BPF summary|attached|loaded' "${SHIELD_LOG}" | awk '!seen[$0]++' | sed 's/^/    /'
}

SP_LOG_OFF=0
show_new_sp_log() {
  local size
  size="$(stat -c%s "${SP_LOG}" 2>/dev/null || echo 0)"
  if [[ "${size}" -gt "${SP_LOG_OFF}" ]]; then
    tail -c +$((SP_LOG_OFF + 1)) "${SP_LOG}" | sed 's/^/    /'
  else
    echo "    (no new mock SP log lines)"
  fi
  SP_LOG_OFF="${size}"
}

banner "0. Building sap-shield (pure Go, zero clang/LLVM) & starting the synthetic SAP SAML SP"

if [[ ! -x "${SHIELD_BIN}" ]]; then
  (cd "${ROOT_DIR}" && go build -o "${SHIELD_BIN}" ./cmd/sap-shield)
fi

mkdir -p "${CGROUP_DIR}"
python3 "${ROOT_DIR}/demo/sap_saml_sp.py" --host 127.0.0.1 --port "${PORT}" >"${SP_LOG}" 2>&1 &
SP_PID=$!
echo "${SP_PID}" > "${CGROUP_DIR}/cgroup.procs"

for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:${PORT}/_stats" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done

echo "Cgroup v2 : ${CGROUP_DIR}"
echo "Mock SAP  : http://127.0.0.1:${PORT} (pid=${SP_PID}, synthetic lab target)"
echo "Advisory  : CVE-2026-120017 / SAP Note 3849308 (forged unsigned SAML -> ABAP user)"

FORGED_DDIC="$(forged_body DDIC)"
FORGED_SAPSTAR="$(forged_body 'SAP*')"

play_attack_sequence() {
  local phase_label="$1"
  local timeout="$2"
  local meta acs1 acs2 flp
  meta="$(http_code GET "http://127.0.0.1:${PORT}/sap/saml2/sp/metadata?sap-client=001" "${timeout}")"
  flp="$(http_code GET "http://127.0.0.1:${PORT}/sap/bc/ui2/flp?sap-client=001" "${timeout}")"
  acs1="$(http_code POST "http://127.0.0.1:${PORT}/sap/saml2/sp/acs/001" "${timeout}" \
    "application/x-www-form-urlencoded" "${FORGED_DDIC}")"
  acs2="$(http_code POST "http://127.0.0.1:${PORT}/sap/saml2/sp/acs/001" "${timeout}" \
    "application/x-www-form-urlencoded" "${FORGED_SAPSTAR}")"
  printf '  [%s] GET  /sap/saml2/sp/metadata?sap-client=001 -> %s\n' "${phase_label}" "${meta}"
  printf '  [%s] GET  /sap/bc/ui2/flp?sap-client=001       -> %s\n' "${phase_label}" "${flp}"
  printf '  [%s] POST /sap/saml2/sp/acs/001 (DDIC, unsigned) -> %s\n' "${phase_label}" "${acs1}"
  printf '  [%s] POST /sap/saml2/sp/acs/001 (SAP*, unsigned) -> %s\n' "${phase_label}" "${acs2}"
  LAST_META="${meta}"; LAST_FLP="${flp}"; LAST_ACS1="${acs1}"; LAST_ACS2="${acs2}"
}

banner "1. BEFORE SHIELD — forged unsigned SAML reaches the SP and authenticates as DDIC / SAP*"

curl -sf -X POST "http://127.0.0.1:${PORT}/_reset" >/dev/null
play_attack_sequence "before" 3
assert_eq "before metadata" "${LAST_META}" "200"
assert_eq "before FLP" "${LAST_FLP}" "200"
assert_eq "before ACS DDIC" "${LAST_ACS1}" "200"
assert_eq "before ACS SAP*" "${LAST_ACS2}" "200"
echo "  userspace /_stats: $(curl -sS "http://127.0.0.1:${PORT}/_stats")"
echo "  mock SP log:"
show_new_sp_log

banner "2. OBSERVE MODE — same attack still succeeds, but the kernel records every /sap/saml2/ request"
curl -sf -X POST "http://127.0.0.1:${PORT}/_reset" >/dev/null
SP_LOG_OFF="$(stat -c%s "${SP_LOG}" 2>/dev/null || echo 0)"
start_shield observe --rule "${PORT}:/sap/saml2/"
play_attack_sequence "observe" 3
assert_eq "observe metadata" "${LAST_META}" "200"
assert_eq "observe ACS DDIC" "${LAST_ACS1}" "200"
echo "  userspace /_stats: $(curl -sS "http://127.0.0.1:${PORT}/_stats")"
stop_shield
show_shield_log

banner "3. ENFORCE (narrow) — drop only POST /sap/saml2/sp/acs/; metadata GET still answers"
curl -sf -X POST "http://127.0.0.1:${PORT}/_reset" >/dev/null
SP_LOG_OFF="$(stat -c%s "${SP_LOG}" 2>/dev/null || echo 0)"
start_shield enforce --rule "${PORT}:POST /sap/saml2/sp/acs/"
play_attack_sequence "acs-only" 0.7
assert_eq "acs-only metadata still allowed" "${LAST_META}" "200"
assert_eq "acs-only FLP still allowed" "${LAST_FLP}" "200"
assert_eq "acs-only ACS DDIC dropped" "${LAST_ACS1}" "DROPPED"
assert_eq "acs-only ACS SAP* dropped" "${LAST_ACS2}" "DROPPED"
echo "  userspace /_stats: $(curl -sS "http://127.0.0.1:${PORT}/_stats")"
echo "  mock SP log (no AUTH_BYPASS lines expected):"
show_new_sp_log
stop_shield
show_shield_log

banner "4. ENFORCE (advisory broad block) — drop everything under /sap/saml2/, keep Fiori/business HTTP"
curl -sf -X POST "http://127.0.0.1:${PORT}/_reset" >/dev/null
SP_LOG_OFF="$(stat -c%s "${SP_LOG}" 2>/dev/null || echo 0)"
start_shield enforce --rule "${PORT}:/sap/saml2/"
play_attack_sequence "broad" 0.7
assert_eq "broad metadata dropped" "${LAST_META}" "DROPPED"
assert_eq "broad FLP still allowed" "${LAST_FLP}" "200"
assert_eq "broad ACS DDIC dropped" "${LAST_ACS1}" "DROPPED"
assert_eq "broad ACS SAP* dropped" "${LAST_ACS2}" "DROPPED"
echo "  userspace /_stats: $(curl -sS "http://127.0.0.1:${PORT}/_stats")"
echo "  mock SP log (no AUTH_BYPASS lines expected):"
show_new_sp_log
stop_shield
show_shield_log

banner "DONE — forged SAML POSTs never reached userspace; benign FLP kept returning 200"
echo "Policy templates: policies/sap-saml-http-shield-observe.json and -enforce.json"
echo "The request path shield is a mitigation, not a fix: patch with SAP Note 3849308."
