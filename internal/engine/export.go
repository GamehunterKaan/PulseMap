package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// Export copies the packets PulseMap shows into a new capture file (D122): the source's own
// format, records and blocks copied byte for byte, in one sequential pass with the indexer's own
// reader, so frames are numbered as the index numbers them (D32).

// ExportResult says what an export wrote.
type ExportResult struct {
	Packets int64 // packet records written
	Secrets bool  // decryption-secrets blocks were copied: the file is as sensitive as the keys
}

// ExportOptions are an export's choices beyond what and where.
type ExportOptions struct {
	// Progress, if set, is called on Export's goroutine every few thousand frames with the
	// capture's bytes read and its size.
	Progress func(read, total int64)
	// WithoutSecrets leaves out pcapng decryption-secrets blocks (D147(5)); Secrets is then false.
	WithoutSecrets bool
	// Frames are frame numbers to copy besides the view's packets: a MAC finding's ARP and
	// neighbour discovery frames (D191(1)). Only those the MAC table lists with a time in the
	// window are copied, a time outside Span() counting at its nearest edge (D197(2)). They count
	// in ExportResult.Packets.
	Frames []uint64
}

// Export writes the packets of v (its filter and selection) in w to a new capture file at dst
// (D122). It first waits, cancellable by ctx, until indexing has ended and v's Progress is Done,
// so it never writes too few packets (D90); a view whose filter uses finding is waited for again
// if new findings reset its pass while its packets were marked. It refuses dst being the
// capture itself, an empty result, a damaged index and a capture file changed since it was opened
// or while it is exported (by size or modification time); it writes a temporary file in dst's
// folder and renames it to dst, leaving nothing behind on failure. Unlike queries it returns an
// error: a write failure, a refusal, a released view or ctx's.
func (c *Capture) Export(ctx context.Context, dst string, v *View, w Window, opt ExportOptions) (ExportResult, error) {
	switch {
	case c.path == "":
		return ExportResult{}, errors.New("export: the capture was not opened from a file")
	case v.x != c.x:
		return ExportResult{}, errors.New("export: the view belongs to another capture")
	}
	if err := c.settle(ctx, v); err != nil {
		return ExportResult{}, err
	}
	src, err := openForExport(c.path)
	if err != nil {
		return ExportResult{}, err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return ExportResult{}, err
	}
	if sameFile(dst, info) {
		return ExportResult{}, errors.New("export: the file to write is the capture itself")
	}
	key, err := captureKey(src, c.path, info)
	if err == nil && key != c.key {
		err = errors.New("export: the capture file has changed since it was opened")
	}
	if err == nil {
		_, err = src.Seek(0, io.SeekStart)
	}
	if err != nil {
		return ExportResult{}, err
	}
	// A record takes at least 16 bytes of the file, which bounds the frame numbers a cached
	// index may claim (#18). A finding view's pass reset by new findings meanwhile (its epoch
	// moved) is waited for again, so the packets come from one complete flow set (D196 R2).
	var want []uint64
	var last uint64
	for {
		var epoch uint64
		if v.pass != nil {
			_, epoch, _ = v.pass.state()
			if !v.pass.done(c.x) {
				if err = c.settle(ctx, v); err != nil {
					break
				}
				continue
			}
		}
		want, last, err = v.frames(ctx, w, uint64(info.Size()/16))
		if err != nil || v.pass == nil {
			break
		}
		if _, now, _ := v.pass.state(); now == epoch {
			break // done when marking began and not reset since: one complete set
		}
	}
	if err == nil && c.x.readErr.Load() != nil {
		err = errIndexDamaged // a block that failed its check was left out: too few packets (#18)
	}
	if err != nil {
		return ExportResult{}, err
	}
	for _, f := range c.x.macFramesIn(opt.Frames, w) { // meta bounds them by the file's size, as above
		for f>>6 >= uint64(len(want)) {
			want = append(want, 0)
		}
		want[f>>6] |= 1 << (f & 63)
		last = max(last, f)
	}
	if c.x.closed.Load() { // perhaps while packets were marked: some may be missing (#94)
		return ExportResult{}, errExportClosed
	}
	if last == 0 {
		return ExportResult{}, errors.New("export: no packets to export")
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".pulsemap-export-*")
	if err != nil {
		return ExportResult{}, err
	}
	var read atomic.Int64
	report := func() {
		if opt.Progress != nil {
			opt.Progress(read.Load(), info.Size())
		}
	}
	has := func(f uint64) bool { return f>>6 < uint64(len(want)) && want[f>>6]&(1<<(f&63)) != 0 }
	packets, secrets, err := copyFrames(ctx, countingReader{ctxReader{ctx, src}, &read}, tmp, has, last, report, opt.WithoutSecrets)
	// On Windows no other program can write the capture during the pass (openForExport); elsewhere
	// this is the check, best effort: a write that keeps the size and the time is not seen.
	if now, e := src.Stat(); e == nil && (now.Size() != info.Size() || !now.ModTime().Equal(info.ModTime())) {
		err = errors.New("export: the capture file changed while it was exported")
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if e := ctx.Err(); e != nil {
		err = e // cancelled, even after the last frame: not written
	}
	if err == nil {
		err = os.Rename(tmp.Name(), dst)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return ExportResult{}, err
	}
	report()
	return ExportResult{Packets: packets, Secrets: secrets}, nil
}

// settle waits until indexing has ended and v's filter pass is done, or ctx is.
func (c *Capture) settle(ctx context.Context, v *View) error {
	select {
	case <-c.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		switch {
		case c.x.closed.Load():
			return errExportClosed
		case v.released():
			return errors.New("export: the view was released")
		case v.Progress().Done:
			return nil
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// ErrCaptureInUse is Export's refusal, on Windows, while another program holds the capture open
// for writing (D147(4)).
var ErrCaptureInUse = errors.New("export: another program has the capture open for writing; close it and try again")

var (
	errIndexDamaged = errors.New("export: the index is damaged; reopen the capture")
	errExportClosed = errors.New("export: the capture is closed")
)

// frames marks the frame numbers of v's packets in w, one bit each, and returns the highest (0:
// none). A frame number of 0 or above most is a damaged index. It scans with scanChunks, so
// indexing and queries go on meanwhile.
func (v *View) frames(ctx context.Context, w Window, most uint64) (want []uint64, last uint64, err error) {
	x := v.x
	x.mu.RLock()
	fs, _ := v.mask()
	nf := len(x.flows)
	x.mu.RUnlock()
	x.scanChunks(ctx, w, fs, nf, func(r record) bool {
		frame := r.frameNo()
		if frame == 0 || frame > most {
			err = errIndexDamaged
			return false
		}
		for frame>>6 >= uint64(len(want)) {
			want = append(want, 0)
		}
		want[frame>>6] |= 1 << (frame & 63)
		last = max(last, frame)
		return true
	})
	if err != nil {
		return nil, 0, err
	}
	return want, last, ctx.Err()
}

// ctxReader fails its reads once ctx is done and reads at most readStep at a time, so a cancelled
// export or indexing stops within one short read rather than after the frames or bytes left to the
// next check (#18, #65).
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p[:min(len(p), readStep)])
}

// sameFile reports whether dst is the file info describes.
func sameFile(dst string, info os.FileInfo) bool {
	d, err := os.Stat(dst)
	return err == nil && os.SameFile(d, info)
}

// exportCheckEvery is how many frames pass between checks of ctx and calls to progress.
const exportCheckEvery = 4096

// copyFrames reads the capture r and writes to w every record whose frame number want marks, up
// to frame last, with what makes them readable: a pcap's file header; a pcapng's section headers
// (their length rewritten to unknown), interface, name-resolution and decryption-secrets blocks.
// Statistics, custom and damaged blocks are dropped, and decryption-secrets blocks too if
// withoutSecrets. It returns the packet records written and
// whether decryption secrets were copied. A capture that ends before frame last has changed
// since it was indexed.
func copyFrames(ctx context.Context, r io.Reader, w io.Writer, want func(frame uint64) bool, last uint64, progress func(), withoutSecrets bool) (packets int64, secrets bool, err error) {
	fr, err := newFrameReader(r)
	if err != nil {
		return 0, false, err
	}
	out := &copier{w: bufio.NewWriterSize(w, 1<<20), withoutSecrets: withoutSecrets}
	var finish func() error // passes the last record read, copying it if kept
	switch fr := fr.(type) {
	case *pcapReader:
		fr.out, out.keep = out, true // the file header, pending before the first record
		finish = func() error { return pass(fr.r, fr.pending, out) }
	case *ngReader:
		fr.out = out
		finish = func() error { return pass(fr.r, fr.pending, out) }
	}
	for frame := uint64(0); frame < last; {
		if frame%exportCheckEvery == 0 {
			if err := ctx.Err(); err != nil {
				return 0, false, err
			}
			if progress != nil {
				progress()
			}
		}
		_, err := fr.next()
		switch {
		case errors.Is(err, errSkippedBlock): // not a frame (D32)
			continue
		case errors.Is(err, io.EOF), errors.Is(err, errDamaged):
			return 0, false, fmt.Errorf("the capture ended at frame %d of %d: changed since it was opened", frame, last)
		case err != nil:
			return 0, false, err
		}
		frame++
		if want(frame) {
			out.keep = true
			packets++
		}
	}
	if err := finish(); err != nil {
		if errors.Is(err, errDamaged) { // the indexer counts a frame over readBuffer from its start
			err = fmt.Errorf("the capture ends inside frame %d, which is cut short and can't be exported", last)
		}
		return 0, false, err
	}
	if err := out.w.Flush(); err != nil {
		return 0, false, err
	}
	return packets, out.secrets, nil
}
