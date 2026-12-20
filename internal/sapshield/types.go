// Package shield implements a pure-Go, zero-CGO eBPF HTTP API path shield
// (cgroup_skb/ingress) and outbound CIDR egress shield (cgroup/connect4) for
// live SAP ABAP HTTP listeners (SAML 2.0 Service Provider paths) on stock
// Linux >= 5.8. Reused for the CVE-2026-120017 SAP SAML 2.0 lab.
package shield

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// Program and map names shared with ebpf/http_shield.bpf.c and ebpf/cgroup_egress.bpf.c.
const (
	ProgHTTPIn = "sap_shield_http_in"
	ProgConn4  = "sap_shield_conn4"

	MapHTTPLPM      = "sap_shield_http_lpm"
	MapMgmtPorts    = "sap_shield_mgmt_ports"
	MapHTTPCounters = "sap_shield_http_counters"
	MapEgressLPM    = "sap_shield_egress_lpm"
	MapNetCounters  = "sap_shield_net_counters"
	MapEvents       = "sap_shield_events"

	// DefaultEventsBytes sizes the sap_shield_events ringbuf (1 MiB, power of two).
	DefaultEventsBytes = 1 << 20

	// HTTPMaxPrefixBytes is the maximum ASCII request-line prefix length in
	// sap_shield_http_lpm keys (KeySize 52 = 4B prefixlen + 2B port + 46B prefix).
	HTTPMaxPrefixBytes = 46
)

// Mode controls whether matched traffic is only reported (observe) or blocked (enforce).
type Mode uint8

const (
	ModeObserve Mode = 0
	ModeEnforce Mode = 1
)

func (m Mode) String() string {
	switch m {
	case ModeObserve:
		return "observe"
	case ModeEnforce:
		return "enforce"
	default:
		return fmt.Sprintf("mode(%d)", uint8(m))
	}
}

// ParseMode parses "enforce" or "observe".
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "enforce":
		return ModeEnforce, nil
	case "observe":
		return ModeObserve, nil
	default:
		return 0, fmt.Errorf("invalid mode %q: want enforce or observe", s)
	}
}

// Action is the rule verdict for a matched request or connection.
type Action uint8

const (
	ActionAllow Action = 0
	ActionDeny  Action = 1
	ActionWatch Action = 2
)

func (a Action) String() string {
	switch a {
	case ActionAllow:
		return "allow"
	case ActionDeny:
		return "deny"
	case ActionWatch:
		return "watch"
	default:
		return fmt.Sprintf("action(%d)", uint8(a))
	}
}

// Per-CPU counter array indexes.
const (
	httpCounterAllowed  = 0
	httpCounterBlocked  = 1
	httpCounterObserved = 2
	httpCounterSlots    = 3

	netCounterAllowed      = 0
	netCounterBlocked      = 1
	netCounterWatched      = 2
	netCounterRingbufDrops = 3
	netCounterSlots        = 4
)

// HTTPKey identifies an inbound HTTP request-line prefix rule in sap_shield_http_lpm.
// Port is the destination TCP port in host byte order; 0 matches any port via
// wildcard fallback in sap_shield_http_in.
type HTTPKey struct {
	Port   uint16
	Prefix string
}

// httpLPMKey is the 52-byte BPF_MAP_TYPE_LPM_TRIE key for sap_shield_http_lpm:
// PrefixLen in bits ((2 + len(prefix)) * 8), big-endian DstPortBE, and up to
// 46 bytes of ASCII request-line prefix.
type httpLPMKey struct {
	PrefixLen uint32
	DstPortBE [2]byte
	Prefix    [HTTPMaxPrefixBytes]byte
}

func newHTTPLPMKey(k HTTPKey) (httpLPMKey, error) {
	if k.Port == 22 {
		return httpLPMKey{}, fmt.Errorf("port 22 (SSH) is protected by the anti-lockout invariant and cannot be shielded")
	}
	if k.Prefix == "" {
		return httpLPMKey{}, fmt.Errorf("http shield prefix must not be empty")
	}
	if len(k.Prefix) > HTTPMaxPrefixBytes {
		return httpLPMKey{}, fmt.Errorf("http shield prefix length %d exceeds max %d", len(k.Prefix), HTTPMaxPrefixBytes)
	}
	var out httpLPMKey
	out.PrefixLen = uint32((2 + len(k.Prefix)) * 8)
	binary.BigEndian.PutUint16(out.DstPortBE[:], k.Port)
	copy(out.Prefix[:], k.Prefix)
	return out, nil
}

func (k httpLPMKey) httpKey() HTTPKey {
	port := binary.BigEndian.Uint16(k.DstPortBE[:])
	n := int(k.PrefixLen)/8 - 2
	if n < 0 {
		n = 0
	}
	if n > HTTPMaxPrefixBytes {
		n = HTTPMaxPrefixBytes
	}
	return HTTPKey{Port: port, Prefix: string(k.Prefix[:n])}
}

// HTTPRule is the 8-byte value stored in sap_shield_http_lpm.
type HTTPRule struct {
	Action Action
	Mode   Mode
	Pad    uint16
	RuleID uint32
}

// egressLPMKey is the 8-byte BPF_MAP_TYPE_LPM_TRIE key for sap_shield_egress_lpm.
type egressLPMKey struct {
	PrefixLen uint32
	Addr      [4]byte
}

func newEgressLPMKey(p netip.Prefix) (egressLPMKey, error) {
	if !p.IsValid() {
		return egressLPMKey{}, fmt.Errorf("invalid prefix %v", p)
	}
	addr := p.Addr().Unmap()
	if !addr.Is4() {
		return egressLPMKey{}, fmt.Errorf("prefix %v is not IPv4", p)
	}
	bits := p.Bits()
	if p.Addr().Is4In6() {
		bits -= 96
	}
	if bits < 0 || bits > 32 {
		return egressLPMKey{}, fmt.Errorf("prefix %v has invalid IPv4 prefix length", p)
	}
	masked, err := addr.Prefix(bits)
	if err != nil {
		return egressLPMKey{}, err
	}
	return egressLPMKey{PrefixLen: uint32(bits), Addr: masked.Addr().As4()}, nil
}

// EgressRule is the 8-byte value stored in sap_shield_egress_lpm.
// Port is destination port in host byte order; 0 matches any port.
type EgressRule struct {
	Action Action
	Mode   Mode
	Port   uint16
	Tag    uint32
}

// EventKind identifies a ringbuf telemetry record.
type EventKind uint32

const (
	EventConnect    EventKind = 1
	EventHTTPShield EventKind = 8
)

func (k EventKind) String() string {
	switch k {
	case EventConnect:
		return "connect"
	case EventHTTPShield:
		return "http_shield"
	default:
		return fmt.Sprintf("kind(%d)", uint32(k))
	}
}

// EventFlagEnforced indicates the kernel dropped the packet or returned -EPERM.
const EventFlagEnforced uint32 = 1 << 0

// Event is one fixed-size 136-byte record emitted by sap_shield_http_in and
// sap_shield_conn4 into sap_shield_events. No implicit padding.
type Event struct {
	TimestampNS uint64
	CgroupID    uint64
	Dev         uint64
	Ino         uint64
	TGID        uint32
	TID         uint32
	UID         uint32
	GID         uint32
	Kind        EventKind
	ActionCode  uint32
	Tag         uint32
	Flags       uint32
	DstIP4      [4]byte // connect dst IPv4 or http_shield src IPv4 (network byte order)
	DstPort     uint16  // destination TCP port (host byte order)
	Family      uint16  // AF_INET / AF_INET6
	Comm        [16]byte
	Path        [48]byte // http_shield matched request-line prefix
}

const eventSize = 136

// Byte offsets of Event fields pinned by TestEventLayoutMatchesAsm.
const (
	evOffTimestamp = 0
	evOffCgroup    = 8
	evOffDev       = 16
	evOffIno       = 24
	evOffTGID      = 32
	evOffTID       = 36
	evOffUID       = 40
	evOffGID       = 44
	evOffKind      = 48
	evOffAction    = 52
	evOffTag       = 56
	evOffFlags     = 60
	evOffDstIP4    = 64
	evOffDstPort   = 68
	evOffFamily    = 70
	evOffComm      = 72
	evOffPath      = 88
)

// Action returns the rule action that produced the event.
func (e Event) Action() Action { return Action(e.ActionCode) }

// Enforced reports whether the kernel blocked the packet or connection.
func (e Event) Enforced() bool { return e.Flags&EventFlagEnforced != 0 }

// CommString returns the task comm up to the first NUL byte.
func (e Event) CommString() string {
	n := bytes.IndexByte(e.Comm[:], 0)
	if n < 0 {
		n = len(e.Comm)
	}
	return string(e.Comm[:n])
}

// PathString returns the captured HTTP request-line prefix trimmed of NULs and CRLF.
func (e Event) PathString() string {
	n := bytes.IndexByte(e.Path[:], 0)
	if n < 0 {
		n = len(e.Path)
	}
	s := string(e.Path[:n])
	if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
		s = s[:idx]
	}
	return s
}

// DstAddr returns the connect destination IPv4 address.
func (e Event) DstAddr() netip.Addr {
	if e.Kind != EventConnect {
		return netip.Addr{}
	}
	return netip.AddrFrom4(e.DstIP4)
}

// SrcAddr returns the HTTP request source IPv4 address (zero Addr for IPv6).
func (e Event) SrcAddr() netip.Addr {
	if e.Kind != EventHTTPShield || e.DstIP4 == ([4]byte{}) {
		return netip.Addr{}
	}
	return netip.AddrFrom4(e.DstIP4)
}

// FormatLine formats an Event as a human-readable single-line log entry.
func (e Event) FormatLine() string {
	switch e.Kind {
	case EventHTTPShield:
		verdict := "OBSERVE HIT"
		if e.Enforced() {
			verdict = "ENFORCE DROP"
		}
		src := "ipv6"
		if addr := e.SrcAddr(); addr.IsValid() {
			src = addr.String()
		}
		return fmt.Sprintf("[%s] %s -> :%d %q", verdict, src, e.DstPort, e.PathString())
	case EventConnect:
		verdict := "OBSERVE CONN"
		if e.Enforced() {
			verdict = "ENFORCE EPERM"
		}
		return fmt.Sprintf("[%s] pid=%d comm=%s -> %s:%d (egress CIDR blocked)",
			verdict, e.TGID, e.CommString(), e.DstAddr(), e.DstPort)
	default:
		return fmt.Sprintf("[%s] action=%s enforced=%v tag=%d", e.Kind, e.Action(), e.Enforced(), e.Tag)
	}
}

// DecodeEvent decodes a raw 136-byte ringbuf record into an Event.
func DecodeEvent(raw []byte) (Event, error) {
	var ev Event
	if len(raw) < eventSize {
		return ev, fmt.Errorf("short event record: %d bytes, want %d", len(raw), eventSize)
	}
	if err := binary.Read(bytes.NewReader(raw[:eventSize]), binary.NativeEndian, &ev); err != nil {
		return ev, fmt.Errorf("decode event: %w", err)
	}
	return ev, nil
}

// HTTPCounters holds per-CPU summed counters for sap_shield_http_in.
type HTTPCounters struct {
	Allowed  uint64 `json:"http_allowed"`
	Blocked  uint64 `json:"http_blocked"`
	Observed uint64 `json:"http_observed"`
}

// NetCounters holds per-CPU summed counters for sap_shield_conn4 and ringbuf drops.
type NetCounters struct {
	Allowed      uint64 `json:"egress_allowed"`
	Blocked      uint64 `json:"egress_blocked"`
	Watched      uint64 `json:"egress_watched"`
	RingbufDrops uint64 `json:"ringbuf_drops"`
}

// Counters aggregates both HTTP and egress BPF counters.
type Counters struct {
	HTTP HTTPCounters `json:"http"`
	Net  NetCounters  `json:"net"`
}
