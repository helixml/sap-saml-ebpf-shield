package shield

import (
	"fmt"

	"github.com/cilium/ebpf/asm"
)

// builder assembles one BPF program with unique labels. Labels are resolved by
// cilium/ebpf's instruction linker; multiple labels placed at the same position
// fold into one symbol via aliases.
type builder struct {
	insns   asm.Instructions
	pending []string
	aliases map[string]string
	seq     int
}

func newBuilder() *builder { return &builder{aliases: map[string]string{}} }

func (b *builder) label(prefix string) string {
	b.seq++
	return fmt.Sprintf("%s_%d", prefix, b.seq)
}

func (b *builder) mark(label string) { b.pending = append(b.pending, label) }

func (b *builder) add(ins ...asm.Instruction) {
	for _, in := range ins {
		if len(b.pending) > 0 {
			in = in.WithSymbol(b.pending[0])
			for _, alias := range b.pending[1:] {
				b.aliases[alias] = b.pending[0]
			}
			b.pending = nil
		}
		b.insns = append(b.insns, in)
	}
}

func (b *builder) finish() (asm.Instructions, error) {
	if len(b.pending) > 0 {
		return nil, fmt.Errorf("label %q marks no instruction", b.pending[0])
	}
	for i, in := range b.insns {
		if ref := in.Reference(); ref != "" {
			if target, ok := b.aliases[ref]; ok {
				b.insns[i] = in.WithReference(target)
			}
		}
	}
	return b.insns, nil
}

// lookupMap emits r0 = bpf_map_lookup_elem(mapName, fp+keyOff).
func (b *builder) lookupMap(mapName string, keyOff int16) {
	b.add(
		asm.LoadMapPtr(asm.R1, 0).WithReference(mapName),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, int32(keyOff)),
		asm.FnMapLookupElem.Call(),
	)
}

// counterInc atomically adds 1 to counters[idx] in a per-CPU array map.
// Uses 4 bytes of stack at slotOff for the index key and clobbers R0-R5.
func (b *builder) counterInc(mapName string, idx int32, slotOff int16) {
	skip := b.label("cnt_skip")
	b.add(asm.StoreImm(asm.RFP, slotOff, int64(idx), asm.Word))
	b.lookupMap(mapName, slotOff)
	b.add(
		asm.JEq.Imm(asm.R0, 0, skip),
		asm.Mov.Imm(asm.R1, 1),
		asm.StoreXAdd(asm.R0, asm.R1, asm.DWord),
	)
	b.mark(skip)
}

// emitTaskEvent reserves a 136-byte ringbuf record in R9, zeroes it, populates
// task-attribution fields (valid in cgroup/connect4 context), runs fill, and submits.
func (b *builder) emitTaskEvent(kind EventKind, fill func(*builder), dropSlotOff int16) {
	drop := b.label("ev_drop")
	done := b.label("ev_done")

	b.add(
		asm.LoadMapPtr(asm.R1, 0).WithReference(MapEvents),
		asm.Mov.Imm(asm.R2, eventSize),
		asm.Mov.Imm(asm.R3, 0),
		asm.FnRingbufReserve.Call(),
		asm.Mov.Reg(asm.R9, asm.R0),
		asm.JEq.Imm(asm.R9, 0, drop),
	)
	for off := int16(0); off < eventSize; off += 4 {
		b.add(asm.StoreImm(asm.R9, off, 0, asm.Word))
	}
	b.add(
		asm.FnKtimeGetNs.Call(),
		asm.StoreMem(asm.R9, evOffTimestamp, asm.R0, asm.DWord),

		asm.FnGetCurrentPidTgid.Call(),
		asm.StoreMem(asm.R9, evOffTID, asm.R0, asm.Word),
		asm.RSh.Imm(asm.R0, 32),
		asm.StoreMem(asm.R9, evOffTGID, asm.R0, asm.Word),

		asm.FnGetCurrentUidGid.Call(),
		asm.StoreMem(asm.R9, evOffUID, asm.R0, asm.Word),
		asm.RSh.Imm(asm.R0, 32),
		asm.StoreMem(asm.R9, evOffGID, asm.R0, asm.Word),

		asm.FnGetCurrentCgroupId.Call(),
		asm.StoreMem(asm.R9, evOffCgroup, asm.R0, asm.DWord),

		asm.Mov.Reg(asm.R1, asm.R9),
		asm.Add.Imm(asm.R1, evOffComm),
		asm.Mov.Imm(asm.R2, 16),
		asm.FnGetCurrentComm.Call(),

		asm.StoreImm(asm.R9, evOffKind, int64(kind), asm.Word),
	)
	if fill != nil {
		fill(b)
	}
	b.add(
		asm.Mov.Reg(asm.R1, asm.R9),
		asm.Mov.Imm(asm.R2, 0),
		asm.FnRingbufSubmit.Call(),
		asm.Ja.Label(done),
	)
	b.mark(drop)
	b.counterInc(MapNetCounters, netCounterRingbufDrops, dropSlotOff)
	b.mark(done)
}
