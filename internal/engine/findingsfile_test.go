package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// richSet uses every field of a set the findings file holds that SetFindings accepts today (MAC
// rows wait for the MAC table), for a capture with at least 3 flows, 2 endpoints and 5 frames.
func richSet(t testing.TB, flows int, key byte) FindingSet {
	port, watch, proto, mac, gap := kind(t, "scan.port"), kind(t, "watch"), kind(t, "spike.protocol"), kind(t, "mac.change"), kind(t, "context.gap")
	kf := make([]FlowBits, len(kindNames))
	kf[port], kf[watch], kf[proto] = flowBits(flows, 0, 1), flowBits(flows, 2), flowBits(flows, 1)
	om := make([]uint32, len(kindNames))
	om[port] = 3
	return FindingSet{Key: [32]byte{key}, KindFlows: kf, Omitted: om, Findings: []Finding{
		{Kind: port, Grade: GradeHigh, Subject: Selection{Endpoints: []EndpointID{0}}, Flows: []FlowID{0, 1}, More: 2,
			Spans: []Window{{-5, 10}, {20, 30}}, Numbers: []Number{{1, -9}, {2, 1 << 40}}},
		{Kind: watch, Grade: GradeLow, Subject: Selection{Flows: []FlowID{2}}, Flows: []FlowID{2}, Rule: 3, Spans: []Window{{0, 1}}},
		{Kind: proto, Grade: GradeMedium, Subject: Selection{Conversations: []ConversationID{0}}, Flows: []FlowID{1},
			Proto: ProtoUDP, Spans: []Window{{2, 3}}},
		{Kind: mac, Grade: GradeMedium, Subject: Selection{Endpoints: []EndpointID{1}}, Frames: []uint64{1, 5}, Spans: []Window{{4, 5}}},
		{Kind: gap, Grade: GradeLow, Spans: []Window{{time.Second, 2 * time.Second}}},
	}}
}

// TestFindingsFileFormat: a set round-trips; a cut, a changed byte, another version or another
// capture's key is refused.
func TestFindingsFileFormat(t *testing.T) {
	key := [32]byte{9}
	s := richSet(t, 100, 1)
	if err := checkFindings(&s, 10, 10, 100, 10, 0, 0); err != nil {
		t.Fatalf("the test's set is refused: %v", err)
	}
	b := encodeFindings(&s, key)
	got, err := decodeFindings(b, key, 100)
	if err != nil || !reflect.DeepEqual(got, s) {
		t.Fatalf("round trip: %v\n%+v\nwant %+v", err, got, s)
	}
	if int64(len(b)) > findingsBound(100) {
		t.Errorf("%d bytes over the bound %d", len(b), findingsBound(100))
	}
	if _, err := decodeFindings(b, [32]byte{8}, 100); err == nil {
		t.Error("another capture's file accepted")
	}
	if _, err := decodeFindings(b, key, 200); err == nil {
		t.Error("a file for another flow table accepted")
	}
	for n := range len(b) {
		if _, err := decodeFindings(b[:n], key, 100); err == nil {
			t.Fatalf("cut to %d bytes of %d: accepted", n, len(b))
		}
	}
	for i := 0; i < len(b); i += 7 {
		c := bytes.Clone(b)
		c[i] ^= 0x10
		if _, err := decodeFindings(c, key, 100); err == nil {
			t.Fatalf("byte %d changed: accepted", i)
		}
	}
	other := resum(bytes.Clone(b), func(c []byte) { binary.LittleEndian.PutUint32(c[4:8], findingsVersion+1) })
	if _, err := decodeFindings(other, key, 100); err == nil {
		t.Error("another version accepted")
	}
}

// resum changes a findings file and writes its checksum again.
func resum(b []byte, change func([]byte)) []byte {
	body := b[:len(b)-sha256.Size]
	change(body)
	sum := sha256.Sum256(body)
	return append(body, sum[:]...)
}

// findingsEntry opens flows.pcapng through a fresh cache, built and committed.
func findingsEntry(t *testing.T) (k *Cache, path string, c *Capture) {
	dir := t.TempDir()
	k, err := OpenCache(filepath.Join(dir, "index"), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	path = copyCapture(t, dir, "flows.pcapng", "a.pcapng")
	c = openCached(t, k, path)
	if !built(c) || !c.entry.kept {
		t.Fatal("expected a built, kept entry")
	}
	return k, path, c
}

// TestFindingsFileCached: SetFindings writes the file of a kept entry; a reopen reads the set
// back; handing it back writes nothing (C5); another set is written (D196 §5).
func TestFindingsFileCached(t *testing.T) {
	k, path, c := findingsEntry(t)
	nf := len(c.Flows())
	file := filepath.Join(c.entry.final, findingsFn)
	s := richSet(t, nf, 1)
	if err := c.SetFindings(s); err != nil {
		t.Fatal(err)
	}
	if _, _, st := c.Findings(); st.NotKept {
		t.Error("written, yet NotKept")
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}
	c.Close()

	c = openCached(t, k, path)
	defer c.Close()
	if built(c) {
		t.Fatal("expected a cached reopen")
	}
	if list, _, st := c.Findings(); len(list) != 0 || st.Phase != FindingsNone {
		t.Errorf("before detect: %d findings, %+v", len(list), st)
	}
	got, ok := c.CachedFindings()
	if !ok || !reflect.DeepEqual(got, s) {
		t.Fatalf("cached: %v %+v", ok, got)
	}
	before, _ := os.Stat(file)
	time.Sleep(20 * time.Millisecond)
	if err := c.SetFindings(got); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(file)
	if !after.ModTime().Equal(before.ModTime()) {
		t.Error("the same set was written again")
	}
	if _, _, st := c.Findings(); st.NotKept || !st.Fresh {
		t.Errorf("handed back: %+v", st)
	}
	if err := c.SetFindings(richSet(t, nf, 2)); err != nil {
		t.Fatal(err)
	}
	if got, ok := c.CachedFindings(); !ok || got.Key != [32]byte{2} {
		t.Errorf("another set: %v key %v", ok, got.Key)
	}
}

// TestFindingsFileRefused: a findings file that fails a check is deleted and CachedFindings says
// false; the index stays, so the next open is still from the cache.
func TestFindingsFileRefused(t *testing.T) {
	k, path, c := findingsEntry(t)
	nf, eps := len(c.Flows()), len(c.Endpoints())
	entryDir := c.entry.final
	file := filepath.Join(entryDir, findingsFn)
	if err := c.SetFindings(richSet(t, nf, 1)); err != nil {
		t.Fatal(err)
	}
	c.Close()
	good, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	bad := richSet(t, nf, 1)
	bad.Findings[0].Subject.Endpoints = []EndpointID{EndpointID(eps)} // past the table
	other := filepath.Join(t.TempDir(), "b.pcapng")
	if err := os.WriteFile(other, mustRead(t, "../../testdata/flows.pcapng"), 0o600); err != nil {
		t.Fatal(err)
	}
	oc := openCached(t, k, other)
	foreign := encodeFindings(ptr(richSet(t, len(oc.Flows()), 1)), oc.entry.key)
	oc.Close()
	for name, b := range map[string][]byte{
		"a changed byte":         func() []byte { c := bytes.Clone(good); c[len(c)/2] ^= 1; return c }(),
		"another version":        resum(bytes.Clone(good), func(c []byte) { c[4]++ }),
		"over the bound":         append(bytes.Clone(good), make([]byte, findingsBound(nf))...),
		"another capture's file": foreign,
		"an ID past the table":   encodeFindings(&bad, c.entry.key),
	} {
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		c := openCached(t, k, path)
		if built(c) {
			t.Fatalf("%s: the index was rebuilt", name)
		}
		if _, ok := c.CachedFindings(); ok {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(file); err == nil {
			t.Errorf("%s: not deleted", name)
		}
		c.Close()
	}
}

func ptr[T any](v T) *T { return &v }

// TestFindingsNotKept: no file without a kept entry; a set handed over while the entry is being
// built is written once it is kept (commit's call); a failed write leaves NotKept, silently.
func TestFindingsNotKept(t *testing.T) {
	u := findingsCapture(t) // uncached
	if err := u.SetFindings(set(t, kind(t, "scan.port"), 0)); err != nil {
		t.Fatal(err)
	}
	if _, _, st := u.Findings(); !st.NotKept {
		t.Error("uncached, yet kept")
	}
	if _, ok := u.CachedFindings(); ok {
		t.Error("uncached capture has cached findings")
	}

	_, _, c := findingsEntry(t)
	defer c.Close()
	nf := len(c.Flows())
	file := filepath.Join(c.entry.final, findingsFn)
	c.entry.kept = false // as between indexing's end and commit's rename
	if err := c.SetFindings(richSet(t, nf, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("written before the entry was kept")
	}
	if _, _, st := c.Findings(); !st.NotKept {
		t.Error("not written, yet kept")
	}
	c.entry.kept = true
	c.entry.saveFindings(c.x)
	if _, _, st := c.Findings(); st.NotKept {
		t.Error("written by commit's call, yet NotKept")
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}

	os.Remove(file)
	if err := os.Mkdir(file, 0o700); err != nil { // the rename onto it fails
		t.Fatal(err)
	}
	if err := c.SetFindings(richSet(t, nf, 2)); err != nil {
		t.Fatalf("a failed write is silent, yet: %v", err)
	}
	if _, _, st := c.Findings(); !st.NotKept {
		t.Error("the write failed, yet kept")
	}
	if _, err := os.Stat(filepath.Join(c.entry.final, findingsTmpFn)); err == nil {
		t.Error("the temporary file was left")
	}
}

// FuzzDecodeFindings: any bytes decode without panicking, and what decodes is canonical: it
// encodes back to the same bytes, and checkFindings judges it without panicking.
func FuzzDecodeFindings(f *testing.F) {
	key := [32]byte{3}
	f.Add(encodeFindings(ptr(richSet(f, 70, 1)), key))
	f.Add(encodeFindings(&FindingSet{}, key))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := decodeFindings(b, key, 70)
		if err != nil {
			return
		}
		if !bytes.Equal(encodeFindings(&s, key), b) {
			t.Fatal("decoded, but encodes to other bytes")
		}
		checkFindings(&s, 10, 10, 70, 10, 2, 2)
	})
}

// TestFindingsUnread: a set with kinds left unread is served with them, and never kept.
func TestFindingsUnread(t *testing.T) {
	_, _, c := findingsEntry(t)
	defer c.Close()
	s := richSet(t, len(c.Flows()), 1)
	has := map[FindingKind]bool{}
	for _, f := range s.Findings {
		has[f.Kind] = true
	}
	for k := FindingKind(1); int(k) < len(kindNames); k++ {
		if !has[k] && s.KindFlows[k] == nil && s.Omitted[k] == 0 {
			s.Unread = append(s.Unread, k)
		}
	}
	s.UnreadErr = "reading packets: a damaged block"
	if err := c.SetFindings(s); err != nil {
		t.Fatal(err)
	}
	_, _, st := c.Findings()
	if st.Phase != FindingsDone || !st.NotKept || !reflect.DeepEqual(st.Unread, s.Unread) || st.UnreadErr != s.UnreadErr {
		t.Errorf("state %+v", st)
	}
	if _, err := os.Stat(filepath.Join(c.entry.final, findingsFn)); !os.IsNotExist(err) {
		t.Errorf("a set with Unread was kept: %v", err)
	}
}

// Close waits for a findings write under way: a caller removing the cache folder after Close never
// races a late findings.tmp (#38).
func TestCloseWaitsForFindingsWrite(t *testing.T) {
	_, _, c := findingsEntry(t)
	c.entry.saving.Lock() // a write under way
	closed := make(chan struct{})
	go func() {
		c.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned during a findings write")
	case <-time.After(50 * time.Millisecond):
	}
	c.entry.saving.Unlock()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close never returned")
	}
}
