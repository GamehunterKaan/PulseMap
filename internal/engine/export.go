package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
)

// Export copies the packets PulseMap shows into a new capture file (D122): the source's own
// format, records and blocks copied byte for byte, in one sequential pass with the indexer's own
// reader, so frames are numbered as the index numbers them (D32).

// exportCheckEvery is how many frames pass between checks of ctx and calls to progress.
const exportCheckEvery = 4096

// copyFrames reads the capture r and writes to w every record whose frame number want marks, up
// to frame last, with what makes them readable: a pcap's file header; a pcapng's section headers
// (their length rewritten to unknown), interface, name-resolution and decryption-secrets blocks.
// Statistics, custom and damaged blocks are dropped. It returns the packet records written and
// whether decryption secrets were copied. A capture that ends before frame last has changed
// since it was indexed.
func copyFrames(ctx context.Context, r io.Reader, w io.Writer, want func(frame uint64) bool, last uint64, progress func()) (packets int64, secrets bool, err error) {
	fr, err := newFrameReader(r)
	if err != nil {
		return 0, false, err
	}
	out := &copier{w: bufio.NewWriterSize(w, 1<<20)}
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
		if errors.Is(err, errDamaged) {
			err = errors.New("the capture ended inside its last wanted frame: changed since it was opened")
		}
		return 0, false, err
	}
	if err := out.w.Flush(); err != nil {
		return 0, false, err
	}
	return packets, out.secrets, nil
}
