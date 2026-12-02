// Issue 113 root-cause tracing (debug builds only): reads the t113_rb ring
// buffer filled by support/ebpf/issue113_trace.h and writes one text line per
// event to $T113_OUT, plus the t113_ctr counters every 5 s and at exit.
// Copied into tracer/ by tools/issue113-rootcause/instrument/apply.sh.

package tracer

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
)

type t113Event struct {
	Ts         uint64
	PrepTs     uint64
	GenMine    uint64
	GenCur     uint64
	CurTs      uint64
	CurIP      uint64
	Sp         uint64
	IP         uint64
	RecKtime   uint64
	PrevTs     uint64
	Kind       uint32
	CPU        uint32
	Pid        uint32
	Tid        uint32
	CurTid     uint32
	PrevTid    uint32
	RecPid     uint32
	RecTid     uint32
	MyOrigin   uint16
	CurOrigin  uint16
	RecOrigin  uint16
	CtxEnd     uint16
	KernEnd    uint16
	FrameEnd   uint16
	GolangEnd  uint16
	ThreadEnd  uint16
	VarEnd     uint16
	NumFrames  uint16
	UserCtx    uint8
	CurUserCtx uint8
	Flags      uint8
}

var t113CounterNames = []string{"prep", "send", "takeover", "takeover_tid_mismatch",
	"no_own", "prev_inflight", "migrated", "rb_full"}

// t113SkipMalformed: skip malformed records instead of stopping the tracer, so
// that corrupt records that do pass the decoder reach HandleTrace.
var t113SkipMalformed = os.Getenv("T113_SKIP_MALFORMED") == "1"

func t113Flags(f uint8) string {
	s := ""
	for i, n := range []string{"TAKEOVER", "NO_OWN", "TID_MISMATCH", "PREV_INFLIGHT", "MIGRATED"} {
		if f&(1<<i) != 0 {
			if s != "" {
				s += "|"
			}
			s += n
		}
	}
	if s == "" {
		s = "-"
	}
	return s
}

func (t *Tracer) startT113Monitor(ctx context.Context) {
	rb := t.ebpfMaps["t113_rb"]
	out := os.Getenv("T113_OUT")
	if rb == nil || out == "" {
		return
	}
	f, err := os.Create(out)
	if err != nil {
		log.Errorf("T113: %v", err)
		return
	}
	rd, err := ringbuf.NewReader(rb)
	if err != nil {
		log.Errorf("T113: %v", err)
		return
	}
	log.Infof("T113: logging issue 113 trace events to %s (skip malformed: %v)", out, t113SkipMalformed)
	w := bufio.NewWriterSize(f, 1<<20)
	go func() {
		defer f.Close()
		defer rd.Close()
		draining := false
		flushTicker := time.NewTicker(time.Second)
		defer flushTicker.Stop()
		ctrTicker := time.NewTicker(5 * time.Second)
		defer ctrTicker.Stop()
		rd.SetDeadline(time.Now().Add(200 * time.Millisecond))
		var rec ringbuf.Record
		for {
			select {
			case <-flushTicker.C:
				w.Flush()
			case <-ctrTicker.C:
				t.t113DumpCounters(w)
			case <-ctx.Done():
				// Drain what is left in the ring buffer, then stop.
				if !draining {
					draining = true
					rd.SetDeadline(time.Unix(1, 0))
				}
			default:
			}
			if err := rd.ReadInto(&rec); err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) && !draining {
					rd.SetDeadline(time.Now().Add(200 * time.Millisecond))
					continue
				}
				t.t113DumpCounters(w)
				w.Flush()
				return
			}
			var ev t113Event
			if _, err := binary.Decode(rec.RawSample, binary.LittleEndian, &ev); err != nil {
				continue
			}
			fmt.Fprintf(w, "T113 SEND ts=%d cpu=%d tid=%d pid=%d user=%d ip=%#x sp=%#x prep_ts=%d "+
				"gen_mine=%d gen_cur=%d my_origin=%d flags=%s prev_tid=%d prev_ts=%d "+
				"cur_tid=%d cur_origin=%d cur_user=%d cur_ip=%#x cur_ts=%d "+
				"rec_pid=%d rec_tid=%d rec_origin=%d rec_ktime=%d ctx=%d kern=%d frame=%d golang=%d "+
				"thread=%d vend=%d nframes=%d\n",
				ev.Ts, ev.CPU, ev.Tid, ev.Pid, ev.UserCtx, ev.IP, ev.Sp, ev.PrepTs,
				ev.GenMine, ev.GenCur, ev.MyOrigin, t113Flags(ev.Flags), ev.PrevTid, ev.PrevTs,
				ev.CurTid, ev.CurOrigin, ev.CurUserCtx, ev.CurIP, ev.CurTs,
				ev.RecPid, ev.RecTid, ev.RecOrigin, ev.RecKtime, ev.CtxEnd, ev.KernEnd, ev.FrameEnd,
				ev.GolangEnd, ev.ThreadEnd, ev.VarEnd, ev.NumFrames)
			if ev.Flags&(1|4) != 0 { // TAKEOVER or TID_MISMATCH: keep it even if we crash next
				w.Flush()
			}
		}
	}()
}

func (t *Tracer) t113DumpCounters(w *bufio.Writer) {
	m := t.ebpfMaps["t113_ctr"]
	if m == nil {
		return
	}
	s := "T113 COUNTERS"
	for i, name := range t113CounterNames {
		var vals []uint64
		if err := m.Lookup(uint32(i), &vals); err != nil {
			continue
		}
		var sum uint64
		for _, v := range vals {
			sum += v
		}
		s += fmt.Sprintf(" %s=%d", name, sum)
	}
	fmt.Fprintf(w, "%s ts=%d\n", s, time.Now().UnixNano())
}
