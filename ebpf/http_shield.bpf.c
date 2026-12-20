// SPDX-License-Identifier: Dual BSD/GPL
//
// http_shield.bpf.c — stock-Linux cgroup_skb/ingress HTTP API path shield.
//
// REFERENCE CO-RE SOURCE. The `sap-shield` Go binary does not require clang/LLVM
// at build or runtime: it assembles the exact same verifier-checked BPF bytecode
// directly in Go via cilium/ebpf/asm (internal/shield/programs.go). This file
// documents the kernel logic and can also be compiled with clang for inspection:
//
//   clang -O2 -g -target bpf -c ebpf/http_shield.bpf.c -o http_shield.bpf.o
//
// Attach (multi-program safe via bpf_link / BPF_F_ALLOW_MULTI):
//   sap_shield_http_in   cgroup_skb/ingress   BPF_CGROUP_INET_INGRESS
//
// Requirements:
//   Stock Linux >= 5.8 with cgroup v2. Zero container restarts, zero sidecar
//   proxies, and zero kernel boot flags (no lsm=bpf required). Works across
//   loopback (lo), Docker bridges, and host NICs behind TLS-terminating proxies
//   (Caddy, Nginx, Envoy).
//
// Helper budget (strictly valid in BPF_PROG_TYPE_CGROUP_SKB softirq context;
// no task-only helpers such as bpf_get_current_pid_tgid):
//   bpf_skb_load_bytes, bpf_map_lookup_elem, bpf_ringbuf_reserve,
//   bpf_ringbuf_submit, bpf_ktime_get_ns.
//
// Verdicts:
//   return 1 (SK_PASS): allow packet through to the workload socket.
//   return 0 (SK_DROP): drop packet in kernel before userspace ever sees it.

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

enum shield_action {
	ACTION_ALLOW = 0,
	ACTION_DENY  = 1,
};

enum shield_mode {
	MODE_OBSERVE = 0,
	MODE_ENFORCE = 1,
};

enum {
	HTTP_CNT_ALLOWED  = 0,
	HTTP_CNT_BLOCKED  = 1,
	HTTP_CNT_OBSERVED = 2,
	HTTP_CNT_SLOTS    = 3,
};

enum {
	NET_CNT_RINGBUF_DROPS = 3,
	NET_CNT_SLOTS         = 4,
};

enum {
	EV_HTTP_SHIELD = 8,
};

#define EV_FLAG_ENFORCED 1

// 52-byte LPM trie key:
//   prefixlen   = (2 + len(prefix)) * 8 bits (384 for full 48-byte lookup key)
//   dst_port_be = destination TCP port in network byte order (0 = wildcard port)
//   prefix      = ASCII HTTP request-line prefix (e.g. "POST /sap/saml2/sp/acs/001")
struct http_lpm_key {
	__u32 prefixlen;
	__be16 dst_port_be;
	__u8 prefix[46];
};

// 8-byte value stored in sap_shield_http_lpm.
struct http_shield_rule {
	__u8 action;   // ACTION_ALLOW (0) | ACTION_DENY (1)
	__u8 mode;     // MODE_OBSERVE (0) | MODE_ENFORCE (1)
	__u16 pad;
	__u32 rule_id;
};

// Shared 136-byte ringbuf telemetry record (Event in internal/shield/types.go).
struct shield_event {
	__u64 ts_ns;
	__u64 cgroup_id;
	__u64 dev;
	__u64 ino;
	__u32 tgid;
	__u32 tid;
	__u32 uid;
	__u32 gid;
	__u32 kind;
	__u32 action;
	__u32 tag;
	__u32 flags;
	__u8 dst_ip4[4];  // source IPv4 for EV_HTTP_SHIELD, network byte order
	__u16 dst_port;   // destination TCP port, host byte order
	__u16 family;
	char comm[16];
	char path[48];    // first bytes of matched HTTP request line
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct http_lpm_key);
	__type(value, struct http_shield_rule);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} sap_shield_http_lpm SEC(".maps");

// Destination TCP ports (host byte order, zero-extended) exempt from the shield.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, __u8);
	__uint(max_entries, 256);
} sap_shield_mgmt_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, HTTP_CNT_SLOTS);
} sap_shield_http_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, NET_CNT_SLOTS);
} sap_shield_net_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} sap_shield_events SEC(".maps");

static __always_inline void count_http(__u32 idx)
{
	__u64 *c = bpf_map_lookup_elem(&sap_shield_http_counters, &idx);

	if (c)
		__sync_fetch_and_add(c, 1);
}

SEC("cgroup_skb/ingress")
int sap_shield_http_in(struct __sk_buff *skb)
{
	__u8 hdr[40];
	__u32 l3_len = 0;
	__u32 src_ip4 = 0;
	__u16 family = AF_INET;
	__be16 dst_port_be;
	__u32 dst_port_host;
	__u32 doff;
	__u32 payload_off;
	struct http_lpm_key key = {};
	struct http_shield_rule *rule;
	__u32 enforced = 0;
	__u32 rule_id = 0;

	// At BPF_CGROUP_INET_INGRESS, skb offset 0 is the L3 IP header.
	if (bpf_skb_load_bytes(skb, 0, hdr, 20) != 0)
		return 1;

	__u8 version = hdr[0] >> 4;
	if (version == 4) {
		__u32 ihl = (__u32)(hdr[0] & 0x0f) << 2;
		if (ihl < 20 || ihl > 60)
			return 1;
		if (hdr[9] != IPPROTO_TCP)
			return 1;
		l3_len = ihl;
		__builtin_memcpy(&src_ip4, hdr + 12, 4);
		family = AF_INET;
	} else if (version == 6) {
		if (bpf_skb_load_bytes(skb, 0, hdr, 40) != 0)
			return 1;
		if (hdr[6] != IPPROTO_TCP)
			return 1;
		l3_len = 40;
		src_ip4 = 0;
		family = AF_INET6;
	} else {
		return 1;
	}

	// Load 20-byte TCP header at l3_len.
	if (bpf_skb_load_bytes(skb, l3_len, hdr, 20) != 0)
		return 1;

	__builtin_memcpy(&dst_port_be, hdr + 2, 2);
	dst_port_host = bpf_ntohs(dst_port_be);

	// Management-port anti-lockout: never touch SSH (port 22) or configured mgmt ports.
	if (dst_port_host == 22)
		return 1;
	if (bpf_map_lookup_elem(&sap_shield_mgmt_ports, &dst_port_host))
		return 1;

	doff = (__u32)((hdr[12] >> 4) & 0x0f) << 2;
	if (doff < 20 || doff > 60)
		return 1;
	payload_off = l3_len + doff;

	// Build 52-byte LPM lookup key: prefixlen = 384 (48 bytes), dst_port_be, 46-byte HTTP prefix.
	key.prefixlen = 384;
	key.dst_port_be = dst_port_be;

	// Try 46, then 24, then 10 bytes so short HTTP requests match while pure
	// SYN/ACK/FIN packets (0 payload bytes) exit immediately.
	if (bpf_skb_load_bytes(skb, payload_off, key.prefix, 46) != 0) {
		if (bpf_skb_load_bytes(skb, payload_off, key.prefix, 24) != 0) {
			if (bpf_skb_load_bytes(skb, payload_off, key.prefix, 10) != 0)
				return 1;
		}
	}

	// 1. Exact destination-port lookup.
	rule = bpf_map_lookup_elem(&sap_shield_http_lpm, &key);
	if (!rule) {
		// 2. Wildcard-port (dst_port_be == 0) fallback.
		key.dst_port_be = 0;
		rule = bpf_map_lookup_elem(&sap_shield_http_lpm, &key);
	}
	if (!rule || rule->action != ACTION_DENY) {
		count_http(HTTP_CNT_ALLOWED);
		return 1;
	}

	rule_id = rule->rule_id;
	if (rule->mode == MODE_ENFORCE) {
		enforced = 1;
		count_http(HTTP_CNT_BLOCKED);
	} else {
		count_http(HTTP_CNT_OBSERVED);
	}

	// Emit ringbuf telemetry using only CGROUP_SKB-safe helpers.
	struct shield_event *ev = bpf_ringbuf_reserve(&sap_shield_events, sizeof(*ev), 0);
	if (!ev) {
		__u32 idx = NET_CNT_RINGBUF_DROPS;
		__u64 *c = bpf_map_lookup_elem(&sap_shield_net_counters, &idx);
		if (c)
			__sync_fetch_and_add(c, 1);
	} else {
		__builtin_memset(ev, 0, sizeof(*ev));
		ev->ts_ns = bpf_ktime_get_ns();
		ev->kind = EV_HTTP_SHIELD;
		ev->action = ACTION_DENY;
		ev->tag = rule_id;
		ev->flags = enforced ? EV_FLAG_ENFORCED : 0;
		__builtin_memcpy(ev->dst_ip4, &src_ip4, 4);
		ev->dst_port = (__u16)dst_port_host;
		ev->family = family;
		__builtin_memcpy(ev->path, key.prefix, 44);
		bpf_ringbuf_submit(ev, 0);
	}

	return enforced ? 0 : 1;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
