// sink is a minimal OTLP profiles gRPC receiver (copied from the issue 115 harness,
// with the sample type added). It prints one JSON line per sample: resource PID and
// executable, all event timestamps of the sample, the profile sample type ("samples", "events" or "alloc_space" ...),
// sample attributes (thread, custom labels) and the frames as
// "<frame type>:<function>" from leaf to root.
// With -exe-substr only samples whose executable path or thread name contains one of
// the substrings (comma-separated).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"

	"go.opentelemetry.io/collector/pdata/pprofile/pprofileotlp"
	"google.golang.org/grpc"
)

type sample struct {
	TS     uint64            `json:"ts"`
	TSS    []uint64          `json:"tss,omitempty"`
	PID    int64             `json:"pid"`
	Type   string            `json:"type"`
	Values []int64           `json:"values,omitempty"`
	Exe    string            `json:"exe"`
	Attrs  map[string]string `json:"attrs"`
	Frames []string          `json:"frames"`
}

type server struct {
	pprofileotlp.UnimplementedGRPCServer
	mu     sync.Mutex
	enc    *json.Encoder
	substr []string
	types  map[string]bool
}

func (s *server) keep(typ, exe, thread string) bool {
	if len(s.types) > 0 && !s.types[typ] {
		return false
	}
	if len(s.substr) == 0 {
		return true
	}
	for _, x := range s.substr {
		if strings.Contains(exe, x) || strings.Contains(thread, x) {
			return true
		}
	}
	return false
}

func (s *server) Export(_ context.Context, req pprofileotlp.ExportRequest) (pprofileotlp.ExportResponse, error) {
	pd := req.Profiles()
	dict := pd.Dictionary()
	strs := dict.StringTable()
	str := func(i int32) string {
		if i < 0 || int(i) >= strs.Len() {
			return ""
		}
		return strs.At(int(i))
	}
	attrTab := dict.AttributeTable()
	attr := func(i int32) (string, string) {
		kv := attrTab.At(int(i))
		return str(kv.KeyStrindex()), kv.Value().AsString()
	}
	locs := dict.LocationTable()
	funcs := dict.FunctionTable()
	stacks := dict.StackTable()

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rp := range pd.ResourceProfiles().All() {
		res := rp.Resource().Attributes()
		pid := int64(-1)
		if v, ok := res.Get("process.pid"); ok {
			pid = v.Int()
		}
		exe := ""
		if v, ok := res.Get("process.executable.path"); ok {
			exe = v.Str()
		}
		for _, sp := range rp.ScopeProfiles().All() {
			for _, p := range sp.Profiles().All() {
				for _, smp := range p.Samples().All() {
					out := sample{PID: pid, Exe: exe, Attrs: map[string]string{},
						Type:   str(p.SampleType().TypeStrindex()),
						Values: smp.Values().AsRaw()}
					if ts := smp.TimestampsUnixNano(); ts.Len() > 0 {
						out.TS = ts.At(0)
						out.TSS = ts.AsRaw()
					}
					for _, ai := range smp.AttributeIndices().All() {
						k, v := attr(ai)
						out.Attrs[k] = v
					}
					if !s.keep(out.Type, exe, out.Attrs["thread.name"]) {
						continue
					}
					if si := smp.StackIndex(); si >= 0 && int(si) < stacks.Len() {
						for _, li := range stacks.At(int(si)).LocationIndices().All() {
							loc := locs.At(int(li))
							ft, errType := "", ""
							for _, ai := range loc.AttributeIndices().All() {
								switch k, v := attr(ai); k {
								case "profile.frame.type":
									ft = v
								case "error.type":
									errType = v
								}
							}
							fn := ""
							if loc.Lines().Len() > 0 {
								fi := loc.Lines().At(0).FunctionIndex()
								if fi >= 0 && int(fi) < funcs.Len() {
									fn = str(funcs.At(int(fi)).NameStrindex())
								}
							}
							switch {
							case errType != "":
								fn = "err=" + errType
							case fn == "":
								fn = fmt.Sprintf("%#x", loc.Address())
							}
							out.Frames = append(out.Frames, ft+":"+fn)
						}
					}
					if err := s.enc.Encode(out); err != nil {
						return pprofileotlp.NewExportResponse(), err
					}
				}
			}
		}
	}
	return pprofileotlp.NewExportResponse(), nil
}

func main() {
	addr := flag.String("listen", "127.0.0.1:48120", "gRPC listen address")
	substr := flag.String("exe-substr", "", "comma-separated substrings of executable path or thread name to keep")
	types := flag.String("types", "", "comma-separated sample types to keep (default: all)")
	flag.Parse()
	l, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	s := &server{enc: json.NewEncoder(os.Stdout)}
	if *substr != "" {
		s.substr = strings.Split(*substr, ",")
	}
	if *types != "" {
		s.types = map[string]bool{}
		for _, t := range strings.Split(*types, ",") {
			s.types[t] = true
		}
	}
	g := grpc.NewServer(grpc.MaxRecvMsgSize(64 << 20))
	pprofileotlp.RegisterGRPCServer(g, s)
	log.Printf("listening on %s", *addr)
	log.Fatal(g.Serve(l))
}
