// sink is a minimal OTLP profiles gRPC receiver for the issue 122 check. It prints
// one JSON line per sample: resource PID and executable, the frames as
// "<frame type>:<function>" from leaf to root, and the mapping of the main
// executable (the first frame whose mapping file name is the executable's base
// name), with the build IDs and FileID (htlhash) the profiler attached to it,
// plus the same attributes for every file mapping in the stack, by file name. With -exe-substr only
// samples whose executable path contains one of the substrings (comma-separated).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path"
	"strings"
	"sync"

	"go.opentelemetry.io/collector/pdata/pprofile/pprofileotlp"
	"google.golang.org/grpc"
)

type mapping struct {
	File  string            `json:"file"`
	Attrs map[string]string `json:"attrs"`
}

type sample struct {
	TS       uint64                       `json:"ts"`
	PID      int64                        `json:"pid"`
	Exe      string                       `json:"exe"`
	Frames   []string                     `json:"frames"`
	Mapping  *mapping                     `json:"exe_mapping,omitempty"`
	Mappings map[string]map[string]string `json:"mappings,omitempty"`
}

type server struct {
	pprofileotlp.UnimplementedGRPCServer
	mu     sync.Mutex
	enc    *json.Encoder
	substr []string
}

func (s *server) keep(exe string) bool {
	if len(s.substr) == 0 {
		return true
	}
	for _, x := range s.substr {
		if strings.Contains(exe, x) {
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
	maps := dict.MappingTable()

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
		if !s.keep(exe) {
			continue
		}
		for _, sp := range rp.ScopeProfiles().All() {
			for _, p := range sp.Profiles().All() {
				for _, smp := range p.Samples().All() {
					out := sample{PID: pid, Exe: exe}
					if ts := smp.TimestampsUnixNano(); ts.Len() > 0 {
						out.TS = ts.At(0)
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
							if mi := loc.MappingIndex(); ft != "kernel" && mi > 0 && int(mi) < maps.Len() {
								mp := maps.At(int(mi))
								name := str(mp.FilenameStrindex())
								if _, ok := out.Mappings[name]; !ok {
									if out.Mappings == nil {
										out.Mappings = map[string]map[string]string{}
									}
									a := map[string]string{}
									for _, ai := range mp.AttributeIndices().All() {
										k, v := attr(ai)
										a[k] = v
									}
									out.Mappings[name] = a
								}
							}
							if out.Mapping == nil && ft != "kernel" {
								if mi := loc.MappingIndex(); mi > 0 && int(mi) < maps.Len() &&
									str(maps.At(int(mi)).FilenameStrindex()) == path.Base(exe) {
									mp := maps.At(int(mi))
									out.Mapping = &mapping{File: str(mp.FilenameStrindex()),
										Attrs: map[string]string{}}
									for _, ai := range mp.AttributeIndices().All() {
										k, v := attr(ai)
										out.Mapping.Attrs[k] = v
									}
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
	addr := flag.String("listen", "127.0.0.1:48923", "gRPC listen address")
	substr := flag.String("exe-substr", "", "comma-separated substrings of the executable path to keep")
	flag.Parse()
	l, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	s := &server{enc: json.NewEncoder(os.Stdout)}
	if *substr != "" {
		s.substr = strings.Split(*substr, ",")
	}
	g := grpc.NewServer(grpc.MaxRecvMsgSize(64 << 20))
	pprofileotlp.RegisterGRPCServer(g, s)
	log.Printf("listening on %s", *addr)
	log.Fatal(g.Serve(l))
}
