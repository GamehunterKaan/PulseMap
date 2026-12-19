package main

import "testing"

// Flags before or after the capture (D123).
func TestParseArgs(t *testing.T) {
	for _, args := range [][]string{
		{"--at", "1:30", "--filter", "tcp port 443", "c.pcap"},
		{"c.pcap", "--at", "1:30", "--filter", "tcp port 443"},
		{"--at=1:30", "c.pcap", "-filter", "tcp port 443"},
	} {
		o, err := parseArgs(args)
		if err != nil || o.capture != "c.pcap" || o.at != "1:30" || !o.atSet || o.filter != "tcp port 443" || !o.filterSet {
			t.Errorf("%q: %+v, %v", args, o, err)
		}
	}
	if o, err := parseArgs(nil); err != nil || o.capture != "" || o.atSet {
		t.Errorf("no arguments: %+v, %v", o, err)
	}
	if _, err := parseArgs([]string{"a.pcap", "b.pcap"}); err == nil {
		t.Error("two captures accepted")
	}
	if o, err := parseArgs([]string{"--version"}); err != nil || !o.version {
		t.Errorf("--version: %+v, %v", o, err)
	}
	if _, err := parseArgs([]string{"--nope", "a.pcap"}); err == nil {
		t.Error("an unknown flag accepted")
	}
}
