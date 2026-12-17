package engine

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// TestUncachedRecordsOnDisk: an uncached Open writes its records to a temporary file, not memory,
// and Close deletes it (D15, D201).
func TestUncachedRecordsOnDisk(t *testing.T) {
	c := openFile(t, t.TempDir(), "a.pcap", nPcap(3, 0))
	if err := c.IndexInMemory(); err != nil {
		t.Fatalf("in memory: %v", err)
	}
	f, ok := c.x.file.(*os.File)
	if !ok {
		t.Fatalf("records in a %T", c.x.file)
	}
	name := f.Name()
	if filepath.Dir(name) != filepath.Clean(os.TempDir()) {
		t.Errorf("records file %s outside the temp folder", name)
	}
	if n := countPackets(c); n != 3 {
		t.Fatalf("%d packets read back", n)
	}
	c.Close()
	if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("records file left after Close: %v", err)
	}
}

// TestUncachedRecordsInMemory: with no usable temp folder the index stays in memory, and
// IndexInMemory says why.
func TestUncachedRecordsInMemory(t *testing.T) {
	gone := filepath.Join(t.TempDir(), "no such folder")
	for _, v := range []string{"TMP", "TEMP", "TMPDIR"} {
		t.Setenv(v, gone)
	}
	dir := filepath.Join(filepath.Dir(gone), "captures")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := openFile(t, dir, "a.pcap", nPcap(3, 0))
	if c.IndexInMemory() == nil {
		t.Fatal("no reason given")
	}
	if _, ok := c.x.file.(*memBacking); !ok {
		t.Fatalf("records in a %T", c.x.file)
	}
	if n := countPackets(c); n != 3 {
		t.Fatalf("%d packets read back", n)
	}
}

// TestTempRecordsGoneAfterKill: a process killed with its records file open leaves no file.
func TestTempRecordsGoneAfterKill(t *testing.T) {
	if os.Getenv("PULSEMAP_TEMPRECORDS_CHILD") == "1" {
		f, err := tempRecords()
		if err != nil {
			os.Stdout.WriteString("error " + err.Error() + "\n")
			os.Exit(1)
		}
		f.WriteAt(make([]byte, 1<<16), 0)
		os.Stdout.WriteString(f.Name() + "\n")
		time.Sleep(time.Minute) // killed meanwhile
		os.Exit(2)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTempRecordsGoneAfterKill$")
	cmd.Env = append(os.Environ(), "PULSEMAP_TEMPRECORDS_CHILD=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		cmd.Process.Kill()
		t.Fatalf("child: %q, %v", line, err)
	}
	name := line[:len(line)-1]
	if runtime.GOOS == "windows" { // elsewhere it is unlinked at once
		if _, err := os.Stat(name); err != nil {
			cmd.Process.Kill()
			t.Fatalf("the child's records file isn't there while it runs: %v", err)
		}
	}
	cmd.Process.Kill()
	cmd.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := os.Stat(name)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("records file %s left after the kill: %v", name, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// countPackets reads every record back, through the block checks (D25).
func countPackets(c *Capture) (n int) {
	c.Packets(c.Span(), func(Packet) bool { n++; return true })
	return n
}

// fullDisk is a records file with room for limit bytes.
type fullDisk struct {
	memBacking
	limit int64
}

var errDiskFull = errors.New("disk full")

func (f *fullDisk) WriteAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > f.limit {
		return 0, errDiskFull
	}
	return f.memBacking.WriteAt(p, off)
}

// TestRecordsDiskFull: a records file that fills stops indexing with Progress().Err, the records
// written before it still queryable, none moved into memory (D66(4), D152).
func TestRecordsDiskFull(t *testing.T) {
	data := mustRead(t, "../../testdata/small.pcap")
	file := &fullDisk{limit: 1}
	c, err := start(bytes.NewReader(data), nil, int64(len(data)), file, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Wait()
	if p := c.Progress(); !p.Done || !errors.Is(p.Err, errDiskFull) {
		t.Fatalf("progress %+v", p)
	}
	if len(file.b) != 0 || c.x.file != backing(file) {
		t.Fatalf("records moved: %d bytes, file %T", len(file.b), c.x.file)
	}
	countPackets(c) // what is indexed stays queryable
}
