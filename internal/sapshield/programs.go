package shield

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
)

const programLicense = "Dual BSD/GPL"

// Stable kernel UAPI offsets.
const (
	sockAddrUserIP4  = 4
	sockAddrUserPort = 24

	ipv4ProtoOff = 9
	ipv4SrcOff   = 12
	ipProtoTCP   = 6
)

const (
	httpLPMMaxEntries   = 4096
	egressLPMMaxEntries = 16384
	mgmtPortMaxEntries  = 256
)

// BuildCollectionSpec assembles the pure-Go eBPF CollectionSpec containing:
//   - sap_shield_http_in (cgroup_skb/ingress, BPF_CGROUP_INET_INGRESS)
//   - sap_shield_conn4   (cgroup/connect4,    BPF_CGROUP_INET4_CONNECT)
//
// No clang/LLVM or CGO is required at build or runtime.
func BuildCollectionSpec(eventsBytes uint32) (*ebpf.CollectionSpec, error) {
	if eventsBytes == 0 {
		eventsBytes = DefaultEventsBytes
	}

	httpInsns, err := buildHTTPShield()
	if err != nil {
		return nil, err
	}
	conn4Insns, err := buildCgroupConnect4()
	if err != nil {
		return nil, err
	}

	return &ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{
			MapHTTPLPM: {
				Name:       MapHTTPLPM,
				Type:       ebpf.LPMTrie,
				KeySize:    52,
				ValueSize:  8,
				MaxEntries: httpLPMMaxEntries,
				Flags:      unix.BPF_F_NO_PREALLOC,
			},
			MapMgmtPorts: {
				Name:       MapMgmtPorts,
				Type:       ebpf.Hash,
				KeySize:    4,
				ValueSize:  1,
				MaxEntries: mgmtPortMaxEntries,
			},
			MapHTTPCounters: {
				Name:       MapHTTPCounters,
				Type:       ebpf.PerCPUArray,
				KeySize:    4,
				ValueSize:  8,
				MaxEntries: httpCounterSlots,
			},
			MapEgressLPM: {
				Name:       MapEgressLPM,
				Type:       ebpf.LPMTrie,
				KeySize:    8,
				ValueSize:  8,
				MaxEntries: egressLPMMaxEntries,
				Flags:      unix.BPF_F_NO_PREALLOC,
			},
			MapNetCounters: {
				Name:       MapNetCounters,
				Type:       ebpf.PerCPUArray,
				KeySize:    4,
				ValueSize:  8,
				MaxEntries: netCounterSlots,
			},
			MapEvents: {
				Name:       MapEvents,
				Type:       ebpf.RingBuf,
				MaxEntries: eventsBytes,
			},
		},
		Programs: map[string]*ebpf.ProgramSpec{
			ProgHTTPIn: {
				Name:         ProgHTTPIn,
				Type:         ebpf.CGroupSKB,
				AttachType:   ebpf.AttachCGroupInetIngress,
				License:      programLicense,
				Instructions: httpInsns,
			},
			ProgConn4: {
				Name:         ProgConn4,
				Type:         ebpf.CGroupSockAddr,
				AttachType:   ebpf.AttachCGroupInet4Connect,
				License:      programLicense,
				Instructions: conn4Insns,
			},
		},
	}, nil
}

// buildHTTPShield assembles cgroup_skb/ingress (BPF_PROG_TYPE_CGROUP_SKB) matching
// ebpf/http_shield.bpf.c.
//
// Strictly uses only CGROUP_SKB-safe helpers (no task-only helpers such as
// bpf_get_current_pid_tgid): FnSkbLoadBytes, FnMapLookupElem, FnRingbufReserve,
// FnRingbufSubmit, FnKtimeGetNs.
//
// Verdicts: 1 (SK_PASS) allow, 0 (SK_DROP) drop.
//
//	R6 skb (then enforced 0|1)   R7 l3_len -> payload_off (then rule_id)
//	R8 src_ip4 (network order, 0 for IPv6)   R9 ringbuf record
//
// Stack (128 bytes total, all multi-byte accesses naturally aligned):
//
//	-128..-88  40B L3/L4 header scratch buffer
//	 -80..-28  52B LPM key: -80 prefixlen (4B), -76 dst_port_be (2B), -74 prefix[46]
//	 -24       4B  mgmt port lookup key (host-order u32)
//	 -20       2B  saved dst_port_host
//	 -18       2B  saved address family (AF_INET / AF_INET6)
//	 -16       2B  saved dst_port_be
//	 -12       4B  http counter index slot
//	  -8       4B  ringbuf drop counter index slot
func buildHTTPShield() (asm.Instructions, error) {
	b := newBuilder()
	ipv6 := b.label("ipv6")
	loadTCP := b.label("load_tcp")
	lookup := b.label("lookup")
	found := b.label("found")
	observe := b.label("observe")
	emit := b.label("emit")
	evDrop := b.label("ev_drop")
	evDone := b.label("ev_done")
	deny := b.label("deny")
	allowCount := b.label("allow_count")
	pass := b.label("pass")

	const (
		offHdr      int16 = -128
		offKey      int16 = -80
		offKeyPort  int16 = -76
		offKeyData  int16 = -74
		offMgmtKey  int16 = -24
		offPortHost int16 = -20
		offFamily   int16 = -18
		offPortBE   int16 = -16
		offCntSlot  int16 = -12
		offDropSlot int16 = -8
	)

	// 1. Load first 20 bytes of L3 header at offset 0.
	b.add(
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, 0),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, int32(offHdr)),
		asm.Mov.Imm(asm.R4, 20),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, pass),

		// Dispatch on IP version = hdr[0] >> 4.
		asm.LoadMem(asm.R2, asm.RFP, offHdr, asm.Byte),
		asm.Mov.Reg(asm.R3, asm.R2),
		asm.RSh.Imm(asm.R3, 4),
		asm.JEq.Imm(asm.R3, 6, ipv6),
		asm.JNE.Imm(asm.R3, 4, pass),

		// IPv4: ihl = (hdr[0] & 0x0f) << 2 in [20, 60], proto == IPPROTO_TCP.
		asm.And.Imm(asm.R2, 0x0f),
		asm.LSh.Imm(asm.R2, 2),
		asm.JLT.Imm(asm.R2, 20, pass),
		asm.JGT.Imm(asm.R2, 60, pass),
		asm.LoadMem(asm.R3, asm.RFP, offHdr+ipv4ProtoOff, asm.Byte),
		asm.JNE.Imm(asm.R3, ipProtoTCP, pass),
		asm.Mov.Reg(asm.R7, asm.R2),
		asm.LoadMem(asm.R8, asm.RFP, offHdr+ipv4SrcOff, asm.Word),
		asm.StoreImm(asm.RFP, offFamily, unix.AF_INET, asm.Half),
		asm.Ja.Label(loadTCP),
	)

	// IPv6: load 40-byte header, check nexthdr (offset 6) == IPPROTO_TCP.
	b.mark(ipv6)
	b.add(
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, 0),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, int32(offHdr)),
		asm.Mov.Imm(asm.R4, 40),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, pass),
		asm.LoadMem(asm.R3, asm.RFP, offHdr+6, asm.Byte),
		asm.JNE.Imm(asm.R3, ipProtoTCP, pass),
		asm.Mov.Imm(asm.R7, 40),
		asm.Mov.Imm(asm.R8, 0),
		asm.StoreImm(asm.RFP, offFamily, unix.AF_INET6, asm.Half),
	)

	// 2. Load 20-byte TCP header at offset R7 (l3_len).
	b.mark(loadTCP)
	b.add(
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Reg(asm.R2, asm.R7),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, int32(offHdr)),
		asm.Mov.Imm(asm.R4, 20),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, pass),

		// Extract dst_port_be (TCP+2), convert to host order, bypass SSH port 22 and sap_shield_mgmt_ports.
		asm.LoadMem(asm.R2, asm.RFP, offHdr+2, asm.Half),
		asm.StoreMem(asm.RFP, offPortBE, asm.R2, asm.Half),
		asm.HostTo(asm.BE, asm.R2, asm.Half),
		asm.JEq.Imm(asm.R2, 22, pass),
		asm.StoreMem(asm.RFP, offPortHost, asm.R2, asm.Half),
		asm.StoreMem(asm.RFP, offMgmtKey, asm.R2, asm.Word),
	)
	b.lookupMap(MapMgmtPorts, offMgmtKey)
	b.add(
		asm.JNE.Imm(asm.R0, 0, pass),

		// TCP data offset doff = ((tcp[12] >> 4) & 0x0f) << 2 in [20, 60].
		asm.LoadMem(asm.R2, asm.RFP, offHdr+12, asm.Byte),
		asm.RSh.Imm(asm.R2, 4),
		asm.And.Imm(asm.R2, 0x0f),
		asm.LSh.Imm(asm.R2, 2),
		asm.JLT.Imm(asm.R2, 20, pass),
		asm.JGT.Imm(asm.R2, 60, pass),
		asm.Add.Reg(asm.R7, asm.R2), // R7 = payload_off [40, 120]

		// 3. Prepare zeroed 52-byte LPM lookup key on stack: prefixlen=384, dst_port_be, 46 zero bytes.
		asm.StoreImm(asm.RFP, offKey, 384, asm.Word),
	)
	for off := offKey + 4; off < offKey+52; off += 4 {
		b.add(asm.StoreImm(asm.RFP, off, 0, asm.Word))
	}
	b.add(
		asm.LoadMem(asm.R2, asm.RFP, offPortBE, asm.Half),
		asm.StoreMem(asm.RFP, offKeyPort, asm.R2, asm.Half),
	)

	// 4. Load HTTP request payload into key+6: try 46B, then 24B, then 10B, else pass (SYN/ACK/FIN).
	b.add(
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Reg(asm.R2, asm.R7),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, int32(offKeyData)),
		asm.Mov.Imm(asm.R4, 46),
		asm.FnSkbLoadBytes.Call(),
		asm.JEq.Imm(asm.R0, 0, lookup),

		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Reg(asm.R2, asm.R7),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, int32(offKeyData)),
		asm.Mov.Imm(asm.R4, 24),
		asm.FnSkbLoadBytes.Call(),
		asm.JEq.Imm(asm.R0, 0, lookup),

		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Reg(asm.R2, asm.R7),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, int32(offKeyData)),
		asm.Mov.Imm(asm.R4, 10),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, pass),
	)

	// 5. LPM lookup: exact dst_port_be first, then wildcard port 0.
	b.mark(lookup)
	b.lookupMap(MapHTTPLPM, offKey)
	b.add(
		asm.JNE.Imm(asm.R0, 0, found),
		asm.StoreImm(asm.RFP, offKeyPort, 0, asm.Half),
	)
	b.lookupMap(MapHTTPLPM, offKey)
	b.add(asm.JEq.Imm(asm.R0, 0, allowCount))

	// 6. Rule matched: evaluate action & mode, bump counter, emit event.
	b.mark(found)
	b.add(
		asm.LoadMem(asm.R2, asm.R0, 0, asm.Byte), // rule.Action
		asm.JNE.Imm(asm.R2, int32(ActionDeny), allowCount),
		asm.LoadMem(asm.R7, asm.R0, 4, asm.Word), // rule.RuleID
		asm.Mov.Imm(asm.R6, 0),                   // enforced = 0
		asm.LoadMem(asm.R3, asm.R0, 1, asm.Byte), // rule.Mode
		asm.JNE.Imm(asm.R3, int32(ModeEnforce), observe),
		asm.Mov.Imm(asm.R6, 1), // enforced = 1
	)
	b.counterInc(MapHTTPCounters, httpCounterBlocked, offCntSlot)
	b.add(asm.Ja.Label(emit))

	b.mark(observe)
	b.counterInc(MapHTTPCounters, httpCounterObserved, offCntSlot)

	// 7. Reserve & submit EventHTTPShield record in sap_shield_events.
	b.mark(emit)
	b.add(
		asm.LoadMapPtr(asm.R1, 0).WithReference(MapEvents),
		asm.Mov.Imm(asm.R2, eventSize),
		asm.Mov.Imm(asm.R3, 0),
		asm.FnRingbufReserve.Call(),
		asm.Mov.Reg(asm.R9, asm.R0),
		asm.JEq.Imm(asm.R9, 0, evDrop),
	)
	for off := int16(0); off < eventSize; off += 4 {
		b.add(asm.StoreImm(asm.R9, off, 0, asm.Word))
	}
	b.add(
		asm.FnKtimeGetNs.Call(),
		asm.StoreMem(asm.R9, evOffTimestamp, asm.R0, asm.DWord),
		asm.StoreImm(asm.R9, evOffKind, int64(EventHTTPShield), asm.Word),
		asm.StoreImm(asm.R9, evOffAction, int64(ActionDeny), asm.Word),
		asm.StoreMem(asm.R9, evOffTag, asm.R7, asm.Word),
		asm.StoreMem(asm.R9, evOffFlags, asm.R6, asm.Word),
		asm.StoreMem(asm.R9, evOffDstIP4, asm.R8, asm.Word),
		asm.LoadMem(asm.R2, asm.RFP, offPortHost, asm.Half),
		asm.StoreMem(asm.R9, evOffDstPort, asm.R2, asm.Half),
		asm.LoadMem(asm.R2, asm.RFP, offFamily, asm.Half),
		asm.StoreMem(asm.R9, evOffFamily, asm.R2, asm.Half),
	)
	for i := int16(0); i < 44; i += 2 {
		b.add(
			asm.LoadMem(asm.R2, asm.RFP, offKeyData+i, asm.Half),
			asm.StoreMem(asm.R9, evOffPath+i, asm.R2, asm.Half),
		)
	}
	b.add(
		asm.Mov.Reg(asm.R1, asm.R9),
		asm.Mov.Imm(asm.R2, 0),
		asm.FnRingbufSubmit.Call(),
		asm.Ja.Label(evDone),
	)
	b.mark(evDrop)
	b.counterInc(MapNetCounters, netCounterRingbufDrops, offDropSlot)
	b.mark(evDone)
	b.add(
		asm.JEq.Imm(asm.R6, 1, deny),
		asm.Mov.Imm(asm.R0, 1),
		asm.Return(),
	)
	b.mark(deny)
	b.add(asm.Mov.Imm(asm.R0, 0), asm.Return())

	b.mark(allowCount)
	b.counterInc(MapHTTPCounters, httpCounterAllowed, offCntSlot)
	b.mark(pass)
	b.add(asm.Mov.Imm(asm.R0, 1), asm.Return())
	return b.finish()
}

// buildCgroupConnect4 assembles cgroup/connect4 (BPF_PROG_TYPE_CGROUP_SOCK_ADDR)
// matching ebpf/cgroup_egress.bpf.c.
//
// Verdicts: 1 allow, 0 deny (connect(2) fails immediately with -EPERM).
//
//	R6 ctx   R7 rule*   R8 enforced(0|1)   R9 ringbuf record
func buildCgroupConnect4() (asm.Instructions, error) {
	b := newBuilder()
	allow := b.label("allow")
	matched := b.label("matched")
	watch := b.label("watch")
	emit := b.label("emit")
	deny := b.label("deny")

	b.add(
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.StoreImm(asm.RFP, -8, 32, asm.Word), // LPM key: prefixlen = 32
		asm.LoadMem(asm.R2, asm.R6, sockAddrUserIP4, asm.Word),
		asm.StoreMem(asm.RFP, -4, asm.R2, asm.Word),
	)
	b.lookupMap(MapEgressLPM, -8)
	b.add(
		asm.JEq.Imm(asm.R0, 0, allow),
		asm.Mov.Reg(asm.R7, asm.R0),

		// Optional destination port filter: rule.Port != 0 && rule.Port != dport => allow.
		asm.LoadMem(asm.R2, asm.R7, 2, asm.Half),
		asm.JEq.Imm(asm.R2, 0, matched),
		asm.LoadMem(asm.R3, asm.R6, sockAddrUserPort, asm.Word),
		asm.HostTo(asm.BE, asm.R3, asm.Half),
		asm.JNE.Reg(asm.R3, asm.R2, allow),
	)
	b.mark(matched)
	b.add(
		asm.LoadMem(asm.R2, asm.R7, 0, asm.Byte), // action
		asm.JEq.Imm(asm.R2, int32(ActionAllow), allow),
		asm.Mov.Imm(asm.R8, 0),
		asm.JNE.Imm(asm.R2, int32(ActionDeny), watch),
		asm.LoadMem(asm.R3, asm.R7, 1, asm.Byte), // mode
		asm.JNE.Imm(asm.R3, int32(ModeEnforce), watch),
		asm.Mov.Imm(asm.R8, 1),
	)
	b.counterInc(MapNetCounters, netCounterBlocked, -16)
	b.add(asm.Ja.Label(emit))

	b.mark(watch)
	b.counterInc(MapNetCounters, netCounterWatched, -16)

	b.mark(emit)
	b.emitTaskEvent(EventConnect, func(b *builder) {
		b.add(
			asm.LoadMem(asm.R2, asm.R7, 0, asm.Byte),
			asm.StoreMem(asm.R9, evOffAction, asm.R2, asm.Word),
			asm.LoadMem(asm.R2, asm.R7, 4, asm.Word),
			asm.StoreMem(asm.R9, evOffTag, asm.R2, asm.Word),
			asm.StoreMem(asm.R9, evOffFlags, asm.R8, asm.Word),
			asm.LoadMem(asm.R2, asm.R6, sockAddrUserIP4, asm.Word),
			asm.StoreMem(asm.R9, evOffDstIP4, asm.R2, asm.Word),
			asm.LoadMem(asm.R2, asm.R6, sockAddrUserPort, asm.Word),
			asm.HostTo(asm.BE, asm.R2, asm.Half),
			asm.StoreMem(asm.R9, evOffDstPort, asm.R2, asm.Half),
			asm.StoreImm(asm.R9, evOffFamily, unix.AF_INET, asm.Half),
		)
	}, -20)
	b.add(
		asm.JEq.Imm(asm.R8, 1, deny),
		asm.Mov.Imm(asm.R0, 1),
		asm.Return(),
	)
	b.mark(deny)
	b.add(asm.Mov.Imm(asm.R0, 0), asm.Return())

	b.mark(allow)
	b.counterInc(MapNetCounters, netCounterAllowed, -16)
	b.add(asm.Mov.Imm(asm.R0, 1), asm.Return())
	return b.finish()
}
