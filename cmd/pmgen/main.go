// Command pmgen generates synthetic captures for tests and measurements (SPEC §14 M0).
// Output is deterministic for a given set of flags. By default hosts talk at random; -network
// shapes the traffic like a network (D76): subnets of clients, a few servers, scans and noise.
//
//	pmgen -o testdata/small.pcapng -n 500 -manifest
//	pmgen -o medium.pcapng -network -hosts 480 -n 100000 -rate 1000 -manifest
//	pmgen -o scan.pcapng -family scan -manifest
//
// -family writes a detection case capture instead (package cases): a clean background with
// injected actors, and with -manifest the findings it must and must not produce.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/GamehunterKaan/PulseMap/cmd/pmgen/cases"
)

func main() {
	var o options
	out := flag.String("o", "", "output file; .pcap or .pcapng (required)")
	flag.IntVar(&o.Packets, "n", 1000, "frames to write")
	flag.IntVar(&o.Hosts, "hosts", 20, "number of hosts")
	flag.Uint64Var(&o.Seed, "seed", 1, "random seed")
	flag.Float64Var(&o.Rate, "rate", 200, "mean packets per second")
	flag.Float64Var(&o.IPv6, "ipv6", 0.2, "share of IP packets that are IPv6")
	flag.Float64Var(&o.NonIP, "nonip", 0.02, "share of frames that are ARP")
	flag.Float64Var(&o.Malformed, "malformed", 0, "share of frames damaged on purpose")
	flag.IntVar(&o.Flows, "flows", 0, "if > 0, IP packets belong to this many long-lived flows; else one source port per packet")
	flag.BoolVar(&o.Network, "network", false, "network-shaped traffic: -hosts clients and servers in subnets, scans, noise; not with -flows")
	flag.IntVar(&o.Snap, "snap", 0, "if > 0, capture each frame to at most this many bytes (its wire length is kept)")
	writeManifest := flag.Bool("manifest", false, "also write <output>.json with the expected counts")
	family := flag.String("family", "", "write a detection case capture of this family: "+strings.Join(cases.Families(), ", "))
	flag.Parse()
	if *family != "" {
		if err := writeCase(*out, *family, o.Seed, *writeManifest); err != nil {
			fmt.Fprintln(os.Stderr, "pmgen:", err)
			os.Exit(1)
		}
		return
	}
	if *out == "" || o.Packets < 0 || o.Hosts < 2 || o.Rate <= 0 || o.Flows < 0 || (o.Network && (o.Hosts < 8 || o.Flows > 0)) {
		flag.Usage()
		os.Exit(2)
	}
	m, err := write(*out, o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pmgen:", err)
		os.Exit(1)
	}
	if *writeManifest {
		b, _ := json.MarshalIndent(m, "", "  ")
		if err := os.WriteFile(*out+".json", append(b, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "pmgen:", err)
			os.Exit(1)
		}
	}
}

func write(path string, o options) (manifest, error) {
	f, err := os.Create(path)
	if err != nil {
		return manifest{}, err
	}
	defer f.Close()
	bw := bufio.NewWriterSize(f, 1<<20)
	var m manifest
	if strings.HasSuffix(path, ".pcapng") {
		w, err := pcapgo.NewNgWriter(bw, layers.LinkTypeEthernet)
		if err != nil {
			return m, err
		}
		if m, err = generate(w, o); err != nil {
			return m, err
		}
		if err := w.Flush(); err != nil {
			return m, err
		}
	} else {
		w := pcapgo.NewWriterNanos(bw)
		if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
			return m, err
		}
		if m, err = generate(w, o); err != nil {
			return m, err
		}
	}
	if err := bw.Flush(); err != nil {
		return m, err
	}
	return m, f.Close()
}

// writeCase writes a family's case capture to path and, if asked, its manifest to path.json.
func writeCase(path, family string, seed uint64, manifest bool) error {
	if path == "" {
		return fmt.Errorf("-o is required")
	}
	c, err := cases.Generate(family, seed)
	if err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	bw := bufio.NewWriterSize(f, 1<<20)
	if strings.HasSuffix(path, ".pcapng") {
		w, err := pcapgo.NewNgWriter(bw, layers.LinkTypeEthernet)
		if err != nil {
			return err
		}
		if err := c.Write(w); err != nil {
			return err
		}
		if err := w.Flush(); err != nil {
			return err
		}
	} else {
		w := pcapgo.NewWriterNanos(bw)
		if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
			return err
		}
		if err := c.Write(w); err != nil {
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if !manifest {
		return nil
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(path+".json", append(b, '\n'), 0o644)
}
