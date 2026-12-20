package main

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/helixml/sap-saml-ebpf-shield/internal/sapshield"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ", ") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	var (
		cgroupPath string
		modeStr    string
		readyFile  string
		rules      stringSliceFlag
		denyCIDRs  stringSliceFlag
	)

	flag.StringVar(&cgroupPath, "cgroup", "/sys/fs/cgroup", "cgroup v2 directory to attach eBPF programs to")
	flag.StringVar(&modeStr, "mode", "enforce", "enforcement mode: enforce or observe")
	flag.Var(&rules, "rule", "HTTP deny rule <[PORT:]METHOD /path | [PORT:]/path> (repeatable; port 0 or omitted = wildcard)")
	flag.Var(&denyCIDRs, "deny-cidr", "outbound IPv4 CIDR to deny via cgroup/connect4 (repeatable)")
	flag.StringVar(&readyFile, "ready-file", "", "optional path to touch once eBPF programs and rules are active")
	flag.Parse()

	mode, err := shield.ParseMode(modeStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	var parsedHTTP []shield.HTTPKey
	for _, r := range rules {
		keys, err := shield.ParseHTTPRuleSpec(r)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error parsing --rule %q: %v\n", r, err)
			os.Exit(2)
		}
		parsedHTTP = append(parsedHTTP, keys...)
	}

	var parsedCIDRs []netip.Prefix
	for _, c := range denyCIDRs {
		p, err := shield.ParseDenyCIDR(c)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error parsing --deny-cidr %q: %v\n", c, err)
			os.Exit(2)
		}
		parsedCIDRs = append(parsedCIDRs, p)
	}

	sh, err := shield.Attach(shield.Config{CgroupPath: cgroupPath})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error attaching eBPF shield: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = sh.Close() }()

	var ruleID uint32 = 1
	for _, k := range parsedHTTP {
		if err := sh.SetHTTPRule(k, shield.HTTPRule{
			Action: shield.ActionDeny,
			Mode:   mode,
			RuleID: ruleID,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "error installing HTTP rule (%d:%s): %v\n", k.Port, k.Prefix, err)
			os.Exit(1)
		}
		ruleID++
	}

	var cidrTag uint32 = 1000
	for _, p := range parsedCIDRs {
		if err := sh.SetEgressRule(p, shield.EgressRule{
			Action: shield.ActionDeny,
			Mode:   mode,
			Tag:    cidrTag,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "error installing egress CIDR rule %s: %v\n", p, err)
			os.Exit(1)
		}
		cidrTag++
	}

	httpID, conn4ID, _ := sh.ProgramIDs()
	fmt.Printf("sap-shield attached to %s (mode=%s, http_prog_id=%d, conn4_prog_id=%d)\n",
		sh.CgroupPath(), mode, httpID, conn4ID)
	fmt.Printf("loaded %d HTTP LPM rule(s) and %d egress CIDR rule(s); port 22 (SSH) exempt\n",
		len(parsedHTTP), len(parsedCIDRs))

	rd, err := sh.OpenEventReader()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error opening ringbuf event reader: %v\n", err)
		os.Exit(1)
	}

	if readyFile != "" {
		if err := os.WriteFile(readyFile, []byte("ready\n"), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not write ready-file %s: %v\n", readyFile, err)
		}
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			ev, err := rd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				fmt.Fprintf(os.Stderr, "ringbuf read error: %v\n", err)
				return
			}
			fmt.Println(ev.FormatLine())
		}
	}()

	sig := <-sigCh
	_ = rd.Close()
	<-done

	cnt, err := sh.Counters()
	fmt.Printf("\nreceived %s — detaching eBPF shield\n", sig)
	if err == nil {
		fmt.Printf("BPF summary: http_allowed=%d http_blocked=%d http_observed=%d | egress_allowed=%d egress_blocked=%d egress_watched=%d ringbuf_drops=%d\n",
			cnt.HTTP.Allowed, cnt.HTTP.Blocked, cnt.HTTP.Observed,
			cnt.Net.Allowed, cnt.Net.Blocked, cnt.Net.Watched, cnt.Net.RingbufDrops)
	}
}
