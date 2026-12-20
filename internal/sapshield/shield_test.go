package shield

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
)

const envTestHelper = "SAP_SHIELD_TEST_HELPER"

func TestMain(m *testing.M) {
	switch os.Getenv(envTestHelper) {
	case "http_server":
		runTestHTTPServer()
		return
	case "connect_probe":
		runTestConnectProbe(os.Getenv("SAP_SHIELD_TARGET"))
		return
	}
	os.Exit(m.Run())
}

func runTestHTTPServer() {
	var dangerousHits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"llama-3.3-70b"}]}`))
	})
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"chatcmpl-demo","choices":[]}`))
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"started":true}`))
	})
	mux.HandleFunc("/update_weights_from_tensor", func(w http.ResponseWriter, r *http.Request) {
		dangerousHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"weights_updated"}`))
	})
	mux.HandleFunc("/api/terminals", func(w http.ResponseWriter, r *http.Request) {
		dangerousHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"1"}`))
	})
	mux.HandleFunc("/_hits", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "%d\n", dangerousHits.Load())
	})

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("ADDR=%s\n", ln.Addr().String())
	srv := &http.Server{Handler: mux}
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		_ = srv.Close()
	}()
	_ = srv.Serve(ln)
}

func runTestConnectProbe(target string) {
	ap, err := netip.ParseAddrPort(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad target %q: %v\n", target, err)
		os.Exit(2)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "socket: %v\n", err)
		os.Exit(2)
	}
	defer unix.Close(fd)

	sa := &unix.SockaddrInet4{
		Port: int(ap.Port()),
		Addr: ap.Addr().As4(),
	}
	err = unix.Connect(fd, sa)
	if errors.Is(err, unix.EPERM) {
		fmt.Println("RESULT=EPERM")
		os.Exit(0)
	}
	fmt.Printf("RESULT=%v\n", err)
	os.Exit(1)
}

func TestEventLayoutMatchesAsm(t *testing.T) {
	var ev Event
	if got := unsafe.Sizeof(ev); got != eventSize {
		t.Fatalf("sizeof(Event) = %d, want %d", got, eventSize)
	}
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"TimestampNS", unsafe.Offsetof(ev.TimestampNS), evOffTimestamp},
		{"CgroupID", unsafe.Offsetof(ev.CgroupID), evOffCgroup},
		{"Dev", unsafe.Offsetof(ev.Dev), evOffDev},
		{"Ino", unsafe.Offsetof(ev.Ino), evOffIno},
		{"TGID", unsafe.Offsetof(ev.TGID), evOffTGID},
		{"TID", unsafe.Offsetof(ev.TID), evOffTID},
		{"UID", unsafe.Offsetof(ev.UID), evOffUID},
		{"GID", unsafe.Offsetof(ev.GID), evOffGID},
		{"Kind", unsafe.Offsetof(ev.Kind), evOffKind},
		{"ActionCode", unsafe.Offsetof(ev.ActionCode), evOffAction},
		{"Tag", unsafe.Offsetof(ev.Tag), evOffTag},
		{"Flags", unsafe.Offsetof(ev.Flags), evOffFlags},
		{"DstIP4", unsafe.Offsetof(ev.DstIP4), evOffDstIP4},
		{"DstPort", unsafe.Offsetof(ev.DstPort), evOffDstPort},
		{"Family", unsafe.Offsetof(ev.Family), evOffFamily},
		{"Comm", unsafe.Offsetof(ev.Comm), evOffComm},
		{"Path", unsafe.Offsetof(ev.Path), evOffPath},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("offsetof(Event.%s) = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestHTTPKeyEncodingAndSafeHelpers(t *testing.T) {
	for _, tc := range []HTTPKey{
		{Port: 30000, Prefix: "POST /update_weights_from_tensor"},
		{Port: 8888, Prefix: "POST /api/terminals"},
		{Port: 0, Prefix: "GET /api/kernels"},
	} {
		raw, err := newHTTPLPMKey(tc)
		if err != nil {
			t.Fatalf("newHTTPLPMKey(%+v): %v", tc, err)
		}
		wantBits := uint32((2 + len(tc.Prefix)) * 8)
		if raw.PrefixLen != wantBits {
			t.Errorf("PrefixLen = %d, want %d", raw.PrefixLen, wantBits)
		}
		if got := raw.httpKey(); got != tc {
			t.Errorf("round-trip = %+v, want %+v", got, tc)
		}
	}

	if _, err := newHTTPLPMKey(HTTPKey{Port: 22, Prefix: "GET /"}); err == nil {
		t.Fatal("expected port 22 to be rejected")
	}
	if _, err := newHTTPLPMKey(HTTPKey{Port: 80, Prefix: ""}); err == nil {
		t.Fatal("expected empty prefix to be rejected")
	}
	if _, err := newHTTPLPMKey(HTTPKey{Port: 80, Prefix: strings.Repeat("a", HTTPMaxPrefixBytes+1)}); err == nil {
		t.Fatal("expected oversized prefix to be rejected")
	}

	// Ensure sap_shield_http_in uses strictly CGROUP_SKB-safe helpers (no task-only helpers).
	spec, err := BuildCollectionSpec(0)
	if err != nil {
		t.Fatalf("BuildCollectionSpec: %v", err)
	}
	allowedHelpers := map[asm.BuiltinFunc]bool{
		asm.FnSkbLoadBytes:   true,
		asm.FnMapLookupElem:  true,
		asm.FnRingbufReserve: true,
		asm.FnRingbufSubmit:  true,
		asm.FnKtimeGetNs:     true,
	}
	for i, ins := range spec.Programs[ProgHTTPIn].Instructions {
		if ins.OpCode.JumpOp() == asm.Call && ins.Src == asm.PseudoCall {
			continue
		}
		if ins.OpCode.Class() == asm.JumpClass && ins.OpCode.JumpOp() == asm.Call {
			fn := asm.BuiltinFunc(ins.Constant)
			if !allowedHelpers[fn] {
				t.Errorf("instruction %d calls non-CGROUP_SKB-safe helper %v", i, fn)
			}
		}
	}
}

func TestParseHTTPRuleSpec(t *testing.T) {
	keys, err := ParseHTTPRuleSpec("30000:POST /update_weights_from_tensor")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 1 || keys[0].Port != 30000 || keys[0].Prefix != "POST /update_weights_from_tensor" {
		t.Fatalf("unexpected keys: %+v", keys)
	}

	keys, err = ParseHTTPRuleSpec("8888:/api/kernels")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 5 {
		t.Fatalf("expected 5 expanded method keys, got %d: %+v", len(keys), keys)
	}
	for _, k := range keys {
		if k.Port != 8888 || !strings.HasSuffix(k.Prefix, " /api/kernels") {
			t.Errorf("unexpected expanded key: %+v", k)
		}
	}

	keys, err = ParseHTTPRuleSpec("POST /api/terminals")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 1 || keys[0].Port != 0 || keys[0].Prefix != "POST /api/terminals" {
		t.Fatalf("expected wildcard port 0, got %+v", keys)
	}

	for _, bad := range []string{
		"",
		"22:GET /",
		"22:POST /ssh",
		"99999:GET /",
		"30000:NOTAMETHOD /foo",
		"30000:POST relative",
	} {
		if _, err := ParseHTTPRuleSpec(bad); err == nil {
			t.Errorf("expected ParseHTTPRuleSpec(%q) to fail", bad)
		}
	}
}

func TestParseDenyCIDR(t *testing.T) {
	p, err := ParseDenyCIDR("169.254.169.254/32")
	if err != nil || p.String() != "169.254.169.254/32" {
		t.Fatalf("got (%v, %v)", p, err)
	}
	p, err = ParseDenyCIDR("198.51.100.42/24")
	if err != nil || p.String() != "198.51.100.0/24" {
		t.Fatalf("expected masked /24, got (%v, %v)", p, err)
	}
	p, err = ParseDenyCIDR("169.254.169.254")
	if err != nil || p.String() != "169.254.169.254/32" {
		t.Fatalf("expected /32 for bare IP, got (%v, %v)", p, err)
	}
	if _, err := ParseDenyCIDR("2001:db8::/32"); err == nil {
		t.Fatal("expected IPv6 CIDR to fail for connect4")
	}
}

func waitEvent(t *testing.T, rd *EventReader, timeout time.Duration, pred func(Event) bool) Event {
	t.Helper()
	ch := make(chan Event, 8)
	errCh := make(chan error, 1)
	stop := make(chan struct{})
	defer close(stop)

	go func() {
		for {
			ev, err := rd.Read()
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			if pred(ev) {
				select {
				case ch <- ev:
				case <-stop:
				}
				return
			}
		}
	}()

	select {
	case ev := <-ch:
		return ev
	case err := <-errCh:
		t.Fatalf("ringbuf read failed while waiting for event: %v", err)
	case <-time.After(timeout):
		t.Fatalf("timed out after %v waiting for matching kernel event", timeout)
	}
	return Event{}
}

// TestKernelShieldLive verifies both sap_shield_http_in (cgroup_skb/ingress) and
// sap_shield_conn4 (cgroup/connect4) against the real Linux kernel verifier,
// loopback TCP sockets, and outbound connect(2) syscalls.
func TestKernelShieldLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("skipping real-kernel eBPF test: requires root / CAP_BPF + CAP_NET_ADMIN")
	}
	var st unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &st); err != nil || st.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Skipf("skipping real-kernel eBPF test: /sys/fs/cgroup is not cgroup v2 (err=%v, magic=0x%x)", err, st.Type)
	}

	cgDir, err := os.MkdirTemp("/sys/fs/cgroup", "sap-shield-test-*")
	if err != nil {
		t.Fatalf("mkdir temp cgroup: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(cgDir) })

	cgFile, err := os.Open(cgDir)
	if err != nil {
		t.Fatalf("open cgroup dir: %v", err)
	}
	t.Cleanup(func() { _ = cgFile.Close() })

	// 1. Start the test HTTP server INSIDE the test cgroup.
	srvCmd := exec.Command(os.Args[0], "-test.run=^$")
	srvCmd.Env = append(os.Environ(), envTestHelper+"=http_server")
	srvCmd.SysProcAttr = &syscall.SysProcAttr{
		UseCgroupFD: true,
		CgroupFD:    int(cgFile.Fd()),
	}
	stdinPipe, err := srvCmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := srvCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("start http_server helper in cgroup: %v", err)
	}
	t.Cleanup(func() {
		_ = stdinPipe.Close()
		_ = srvCmd.Wait()
	})

	line, err := bufio.NewReader(stdoutPipe).ReadString('\n')
	if err != nil {
		t.Fatalf("read server addr: %v", err)
	}
	addr := strings.TrimSpace(strings.TrimPrefix(line, "ADDR="))
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatalf("parse server addr %q: %v", line, err)
	}
	port := ap.Port()
	baseURL := "http://" + addr

	// 2. Attach both eBPF programs to the cgroup live (zero server restart!).
	sh, err := Attach(Config{CgroupPath: cgDir})
	if err != nil {
		t.Fatalf("Attach(%s): %v", cgDir, err)
	}
	t.Cleanup(func() { _ = sh.Close() })

	httpID, conn4ID, err := sh.ProgramIDs()
	if err != nil || httpID == 0 || conn4ID == 0 {
		t.Fatalf("ProgramIDs = (%d, %d, %v), want non-zero", httpID, conn4ID, err)
	}
	t.Logf("attached sap_shield_http_in (id=%d) and sap_shield_conn4 (id=%d) to %s", httpID, conn4ID, cgDir)

	// 3. Program enforce rules:
	//    - exact port for SGLang POST /update_weights_from_tensor
	//    - wildcard port 0 for Jupyter POST /api/terminals
	//    - egress deny CIDR 198.51.100.0/24
	sglangKey := HTTPKey{Port: port, Prefix: "POST /update_weights_from_tensor"}
	jupyterKey := HTTPKey{Port: 0, Prefix: "POST /api/terminals"}
	if err := sh.SetHTTPRule(sglangKey, HTTPRule{Action: ActionDeny, Mode: ModeEnforce, RuleID: 101}); err != nil {
		t.Fatalf("SetHTTPRule(sglang): %v", err)
	}
	if err := sh.SetHTTPRule(jupyterKey, HTTPRule{Action: ActionDeny, Mode: ModeEnforce, RuleID: 102}); err != nil {
		t.Fatalf("SetHTTPRule(jupyter): %v", err)
	}
	if err := sh.SetEgressRule(netip.MustParsePrefix("198.51.100.0/24"), EgressRule{
		Action: ActionDeny,
		Mode:   ModeEnforce,
		Tag:    201,
	}); err != nil {
		t.Fatalf("SetEgressRule: %v", err)
	}

	rd, err := sh.OpenEventReader()
	if err != nil {
		t.Fatalf("OpenEventReader: %v", err)
	}
	t.Cleanup(func() { _ = rd.Close() })

	newClient := func(timeout time.Duration) *http.Client {
		return &http.Client{
			Timeout:   timeout,
			Transport: &http.Transport{DisableKeepAlives: true},
		}
	}

	// 4. Benign inference & notebook status endpoints MUST return 200 OK.
	okClient := newClient(2 * time.Second)
	for _, req := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/models"},
		{http.MethodPost, "/v1/chat/completions"},
		{http.MethodGet, "/api/status"},
	} {
		var body io.Reader
		if req.method == http.MethodPost {
			body = strings.NewReader(`{"model":"llama-3.3-70b","messages":[{"role":"user","content":"hi"}]}`)
		}
		r, err := http.NewRequest(req.method, baseURL+req.path, body)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := okClient.Do(r)
		if err != nil {
			t.Fatalf("%s %s failed: %v", req.method, req.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s status = %d, want 200", req.method, req.path, resp.StatusCode)
		}
	}

	// 5. Dangerous endpoints MUST be dropped in kernel (0 server handler hits!).
	dropClient := newClient(500 * time.Millisecond)
	for _, tc := range []struct {
		path   string
		ruleID uint32
	}{
		{"/update_weights_from_tensor", 101},
		{"/api/terminals", 102},
	} {
		resp, err := dropClient.Post(baseURL+tc.path, "application/json", strings.NewReader(`{}`))
		if err == nil {
			resp.Body.Close()
			t.Fatalf("POST %s succeeded (%d); expected kernel SK_DROP", tc.path, resp.StatusCode)
		}
		ev := waitEvent(t, rd, 3*time.Second, func(e Event) bool {
			return e.Kind == EventHTTPShield && e.Tag == tc.ruleID
		})
		t.Logf("kernel HTTP drop event: %s", ev.FormatLine())
		if !ev.Enforced() || ev.DstPort != port || ev.SrcAddr() != netip.MustParseAddr("127.0.0.1") {
			t.Errorf("unexpected HTTP event: %+v", ev)
		}
		if !strings.HasPrefix(ev.PathString(), "POST "+tc.path) {
			t.Errorf("event path = %q, want prefix %q", ev.PathString(), "POST "+tc.path)
		}
	}

	// Verify server handler invocation count is strictly 0.
	hitsResp, err := okClient.Get(baseURL + "/_hits")
	if err != nil {
		t.Fatalf("GET /_hits: %v", err)
	}
	hitsBody, _ := io.ReadAll(hitsResp.Body)
	hitsResp.Body.Close()
	if strings.TrimSpace(string(hitsBody)) != "0" {
		t.Fatalf("dangerous endpoint handler hits = %q, want 0", strings.TrimSpace(string(hitsBody)))
	}

	// 6. Outbound connect() to 198.51.100.42:80 from inside the cgroup MUST fail with EPERM.
	probeCmd := exec.Command(os.Args[0], "-test.run=^$")
	probeCmd.Env = append(os.Environ(), envTestHelper+"=connect_probe", "SAP_SHIELD_TARGET=198.51.100.42:80")
	probeCmd.SysProcAttr = &syscall.SysProcAttr{
		UseCgroupFD: true,
		CgroupFD:    int(cgFile.Fd()),
	}
	out, err := probeCmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "RESULT=EPERM") {
		t.Fatalf("connect probe failed: err=%v output=%q (want RESULT=EPERM)", err, string(out))
	}
	connEv := waitEvent(t, rd, 3*time.Second, func(e Event) bool {
		return e.Kind == EventConnect && e.Tag == 201
	})
	t.Logf("kernel connect4 EPERM event: %s", connEv.FormatLine())
	if !connEv.Enforced() || connEv.DstAddr() != netip.MustParseAddr("198.51.100.42") || connEv.DstPort != 80 {
		t.Errorf("unexpected connect event: %+v", connEv)
	}

	// 7. Observe mode allows the HTTP request while incrementing Observed and emitting telemetry.
	if err := sh.SetHTTPRule(sglangKey, HTTPRule{Action: ActionDeny, Mode: ModeObserve, RuleID: 103}); err != nil {
		t.Fatalf("SetHTTPRule(observe): %v", err)
	}
	resp, err := okClient.Post(baseURL+"/update_weights_from_tensor", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("observe-mode POST failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("observe-mode status = %d, want 200", resp.StatusCode)
	}
	obsEv := waitEvent(t, rd, 3*time.Second, func(e Event) bool {
		return e.Kind == EventHTTPShield && e.Tag == 103
	})
	if obsEv.Enforced() {
		t.Errorf("observe event should have Enforced=false: %+v", obsEv)
	}

	cnt, err := sh.Counters()
	if err != nil {
		t.Fatalf("Counters: %v", err)
	}
	t.Logf("BPF counters: %+v", cnt)
	if cnt.HTTP.Allowed < 3 || cnt.HTTP.Blocked < 2 || cnt.HTTP.Observed < 1 {
		t.Errorf("unexpected HTTP counters: %+v", cnt.HTTP)
	}
	if cnt.Net.Blocked < 1 {
		t.Errorf("unexpected Net counters: %+v", cnt.Net)
	}
}
