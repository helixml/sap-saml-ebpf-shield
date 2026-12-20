// SPDX-License-Identifier: Dual BSD/GPL
//
// cgroup_egress.bpf.c — stock-Linux cgroup/connect4 outbound CIDR shield.
//
// REFERENCE CO-RE SOURCE. The `sap-shield` Go binary does not require clang/LLVM
// at build or runtime: it assembles the exact same verifier-checked BPF bytecode
// directly in Go via cilium/ebpf/asm (internal/shield/programs.go). This file
// documents the kernel logic and can also be compiled with clang for inspection:
//
//   clang -O2 -g -target bpf -c ebpf/cgroup_egress.bpf.c -o cgroup_egress.bpf.o
//
// Attach (multi-program safe via bpf_link / BPF_F_ALLOW_MULTI):
//   sap_shield_conn4   cgroup/connect4   BPF_CGROUP_INET4_CONNECT
//
// Use cases:
//   Block outbound connections from the shielded workload cgroup (optional layer)
//   servers to cloud metadata endpoints (169.254.169.254/32) or restricted
//   internal/RFC5737 subnets (198.51.100.0/24).
//
// Verdicts:
//   return 1: allow connect(2).
//   return 0: deny connect(2) immediately with -EPERM before any SYN leaves the host.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef AF_INET
#define AF_INET 2
#endif

enum shield_action {
	ACTION_ALLOW = 0,
	ACTION_DENY  = 1,
	ACTION_WATCH = 2,
};

enum shield_mode {
	MODE_OBSERVE = 0,
	MODE_ENFORCE = 1,
};

enum {
	NET_CNT_ALLOWED       = 0,
	NET_CNT_BLOCKED       = 1,
	NET_CNT_WATCHED       = 2,
	NET_CNT_RINGBUF_DROPS = 3,
	NET_CNT_SLOTS         = 4,
};

enum {
	EV_CONNECT = 1,
};

#define EV_FLAG_ENFORCED 1

// 8-byte IPv4 LPM trie key: prefix length in bits + address in network byte order.
struct egress_lpm_key {
	__u32 prefixlen;
	__u8 addr[4];
};

// 8-byte value stored in sap_shield_egress_lpm.
struct egress_rule {
	__u8 action;  // ACTION_ALLOW | ACTION_DENY | ACTION_WATCH
	__u8 mode;    // MODE_OBSERVE | MODE_ENFORCE
	__u16 port;   // destination port in host byte order; 0 = any port
	__u32 tag;    // opaque rule id echoed in ringbuf events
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
	__u8 dst_ip4[4];  // destination IPv4, network byte order
	__u16 dst_port;   // destination port, host byte order
	__u16 family;
	char comm[16];
	char path[48];
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct egress_lpm_key);
	__type(value, struct egress_rule);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} sap_shield_egress_lpm SEC(".maps");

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

static __always_inline void count_net(__u32 idx)
{
	__u64 *c = bpf_map_lookup_elem(&sap_shield_net_counters, &idx);

	if (c)
		__sync_fetch_and_add(c, 1);
}

SEC("cgroup/connect4")
int sap_shield_conn4(struct bpf_sock_addr *ctx)
{
	struct egress_lpm_key key = { .prefixlen = 32 };
	struct egress_rule *rule;
	struct shield_event *ev;
	__u32 ip4 = ctx->user_ip4;
	__u16 dport = bpf_ntohs((__u16)ctx->user_port);
	__u32 enforced = 0;

	__builtin_memcpy(key.addr, &ip4, sizeof(ip4));
	rule = bpf_map_lookup_elem(&sap_shield_egress_lpm, &key);
	if (!rule || (rule->port && rule->port != dport)) {
		count_net(NET_CNT_ALLOWED);
		return 1;
	}
	if (rule->action == ACTION_ALLOW) {
		count_net(NET_CNT_ALLOWED);
		return 1;
	}

	if (rule->action == ACTION_DENY && rule->mode == MODE_ENFORCE) {
		enforced = 1;
		count_net(NET_CNT_BLOCKED);
	} else {
		count_net(NET_CNT_WATCHED);
	}

	ev = bpf_ringbuf_reserve(&sap_shield_events, sizeof(*ev), 0);
	if (!ev) {
		count_net(NET_CNT_RINGBUF_DROPS);
	} else {
		__u64 pid_tgid = bpf_get_current_pid_tgid();
		__u64 uid_gid = bpf_get_current_uid_gid();

		__builtin_memset(ev, 0, sizeof(*ev));
		ev->ts_ns = bpf_ktime_get_ns();
		ev->tid = (__u32)pid_tgid;
		ev->tgid = pid_tgid >> 32;
		ev->uid = (__u32)uid_gid;
		ev->gid = uid_gid >> 32;
		ev->cgroup_id = bpf_get_current_cgroup_id();
		bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
		ev->kind = EV_CONNECT;
		ev->action = rule->action;
		ev->tag = rule->tag;
		ev->flags = enforced ? EV_FLAG_ENFORCED : 0;
		__builtin_memcpy(ev->dst_ip4, &ip4, sizeof(ip4));
		ev->dst_port = dport;
		ev->family = AF_INET;
		bpf_ringbuf_submit(ev, 0);
	}

	return enforced ? 0 : 1;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
