package shield

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// Config configures a live Shield attachment on a cgroup v2 directory.
type Config struct {
	CgroupPath  string
	EventsBytes uint32
}

// Shield owns the loaded eBPF collection and active cgroup v2 links.
type Shield struct {
	mu         sync.Mutex
	closed     bool
	cgroupPath string
	coll       *ebpf.Collection
	httpLink   link.Link
	conn4Link  link.Link
}

// Attach loads sap_shield_http_in and sap_shield_conn4 into the kernel and attaches
// both to cfg.CgroupPath using multi-program safe cgroup links (bpf_link / BPF_F_ALLOW_MULTI).
func Attach(cfg Config) (*Shield, error) {
	if cfg.CgroupPath == "" {
		return nil, fmt.Errorf("cgroup path is required")
	}
	cgPath := filepath.Clean(cfg.CgroupPath)
	var st unix.Statfs_t
	if err := unix.Statfs(cgPath, &st); err != nil {
		return nil, fmt.Errorf("statfs cgroup %s: %w", cgPath, err)
	}
	if st.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, fmt.Errorf("%s is not a cgroup v2 filesystem (magic=0x%x)", cgPath, st.Type)
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	spec, err := BuildCollectionSpec(cfg.EventsBytes)
	if err != nil {
		return nil, fmt.Errorf("build eBPF collection spec: %w", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("load eBPF programs (verifier): %+v", ve)
		}
		return nil, fmt.Errorf("load eBPF programs: %w", err)
	}

	httpLink, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgPath,
		Attach:  ebpf.AttachCGroupInetIngress,
		Program: coll.Programs[ProgHTTPIn],
	})
	if err != nil {
		coll.Close()
		return nil, fmt.Errorf("attach %s to %s: %w", ProgHTTPIn, cgPath, err)
	}

	conn4Link, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgPath,
		Attach:  ebpf.AttachCGroupInet4Connect,
		Program: coll.Programs[ProgConn4],
	})
	if err != nil {
		_ = httpLink.Close()
		coll.Close()
		return nil, fmt.Errorf("attach %s to %s: %w", ProgConn4, cgPath, err)
	}

	return &Shield{
		cgroupPath: cgPath,
		coll:       coll,
		httpLink:   httpLink,
		conn4Link:  conn4Link,
	}, nil
}

// CgroupPath returns the cgroup v2 path this shield is attached to.
func (s *Shield) CgroupPath() string { return s.cgroupPath }

// ProgramIDs returns the kernel BPF program IDs for sap_shield_http_in and sap_shield_conn4.
func (s *Shield) ProgramIDs() (httpProgID, conn4ProgID ebpf.ProgramID, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, 0, errors.New("shield closed")
	}
	hi, err := s.coll.Programs[ProgHTTPIn].Info()
	if err != nil {
		return 0, 0, err
	}
	ci, err := s.coll.Programs[ProgConn4].Info()
	if err != nil {
		return 0, 0, err
	}
	hid, _ := hi.ID()
	cid, _ := ci.ID()
	return hid, cid, nil
}

// SetHTTPRule installs or updates an inbound HTTP request-line prefix rule.
func (s *Shield) SetHTTPRule(key HTTPKey, rule HTTPRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("shield closed")
	}
	k, err := newHTTPLPMKey(key)
	if err != nil {
		return err
	}
	return s.coll.Maps[MapHTTPLPM].Update(&k, &rule, ebpf.UpdateAny)
}

// DeleteHTTPRule removes an inbound HTTP request-line prefix rule.
func (s *Shield) DeleteHTTPRule(key HTTPKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("shield closed")
	}
	k, err := newHTTPLPMKey(key)
	if err != nil {
		return err
	}
	err = s.coll.Maps[MapHTTPLPM].Delete(&k)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// SetEgressRule installs or updates an outbound IPv4 CIDR rule in sap_shield_egress_lpm.
func (s *Shield) SetEgressRule(prefix netip.Prefix, rule EgressRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("shield closed")
	}
	k, err := newEgressLPMKey(prefix)
	if err != nil {
		return err
	}
	return s.coll.Maps[MapEgressLPM].Update(&k, &rule, ebpf.UpdateAny)
}

// DeleteEgressRule removes an outbound IPv4 CIDR rule.
func (s *Shield) DeleteEgressRule(prefix netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("shield closed")
	}
	k, err := newEgressLPMKey(prefix)
	if err != nil {
		return err
	}
	err = s.coll.Maps[MapEgressLPM].Delete(&k)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// SetMgmtPorts configures TCP destination ports exempt from HTTP shielding.
func (s *Shield) SetMgmtPorts(ports []uint16) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("shield closed")
	}
	m := s.coll.Maps[MapMgmtPorts]
	one := uint8(1)
	for _, p := range ports {
		k := uint32(p)
		if err := m.Update(&k, &one, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("set mgmt port %d: %w", p, err)
		}
	}
	return nil
}

// Counters reads and sums all per-CPU HTTP and egress counters.
func (s *Shield) Counters() (Counters, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Counters{}, errors.New("shield closed")
	}
	var out Counters
	var err error
	if out.HTTP.Allowed, err = sumPerCPU(s.coll.Maps[MapHTTPCounters], httpCounterAllowed); err != nil {
		return out, err
	}
	if out.HTTP.Blocked, err = sumPerCPU(s.coll.Maps[MapHTTPCounters], httpCounterBlocked); err != nil {
		return out, err
	}
	if out.HTTP.Observed, err = sumPerCPU(s.coll.Maps[MapHTTPCounters], httpCounterObserved); err != nil {
		return out, err
	}
	if out.Net.Allowed, err = sumPerCPU(s.coll.Maps[MapNetCounters], netCounterAllowed); err != nil {
		return out, err
	}
	if out.Net.Blocked, err = sumPerCPU(s.coll.Maps[MapNetCounters], netCounterBlocked); err != nil {
		return out, err
	}
	if out.Net.Watched, err = sumPerCPU(s.coll.Maps[MapNetCounters], netCounterWatched); err != nil {
		return out, err
	}
	if out.Net.RingbufDrops, err = sumPerCPU(s.coll.Maps[MapNetCounters], netCounterRingbufDrops); err != nil {
		return out, err
	}
	return out, nil
}

func sumPerCPU(m *ebpf.Map, idx uint32) (uint64, error) {
	var vals []uint64
	if err := m.Lookup(&idx, &vals); err != nil {
		return 0, err
	}
	var total uint64
	for _, v := range vals {
		total += v
	}
	return total, nil
}

// EventReader streams decoded Event records from the sap_shield_events ringbuf.
type EventReader struct {
	rd *ringbuf.Reader
}

// OpenEventReader opens a ringbuf reader for live kernel telemetry events.
func (s *Shield) OpenEventReader() (*EventReader, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("shield closed")
	}
	rd, err := ringbuf.NewReader(s.coll.Maps[MapEvents])
	if err != nil {
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}
	return &EventReader{rd: rd}, nil
}

// Read blocks until the next kernel event arrives or the reader is closed.
func (r *EventReader) Read() (Event, error) {
	rec, err := r.rd.Read()
	if err != nil {
		return Event{}, err
	}
	return DecodeEvent(rec.RawSample)
}

// Close unblocks any in-flight Read and releases the ringbuf reader.
func (r *EventReader) Close() error { return r.rd.Close() }

// Close detaches both cgroup links and closes the BPF collection.
func (s *Shield) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var errs []error
	if s.httpLink != nil {
		if err := s.httpLink.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.conn4Link != nil {
		if err := s.conn4Link.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.coll != nil {
		s.coll.Close()
	}
	return errors.Join(errs...)
}
