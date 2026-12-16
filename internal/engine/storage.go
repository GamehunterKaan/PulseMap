package engine

import (
	"container/list"
	"encoding/binary"
	"hash/crc32"
	"io"
	"sort"
	"sync"
)

// The index's records on disk (D33): an append-only file of chunks, each chunk's records sorted
// by time on their own and cut into blocks. A directory in memory keeps each chunk's time range
// and each block's totals (D65), and blocks are read with ReadAt through a bounded cache.

const (
	recordSize  = 24 // D32
	blockLen    = 1024
	chunkLen    = 64 * blockLen
	cacheBlocks = 2048 // 48 MiB of decoded blocks
)

// backing holds an index file: an *os.File, or memory for an uncached Open.
type backing interface {
	io.ReaderAt
	io.WriterAt
	Close() error
}

// memBacking is a growable file in memory.
type memBacking struct {
	mu sync.RWMutex
	b  []byte
}

func (m *memBacking) ReadAt(p []byte, off int64) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if off >= int64(len(m.b)) {
		return 0, io.EOF
	}
	n := copy(p, m.b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (m *memBacking) WriteAt(p []byte, off int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if end := off + int64(len(p)); end > int64(len(m.b)) {
		m.b = append(m.b, make([]byte, end-int64(len(m.b)))...)
	}
	return copy(m.b[off:], p), nil
}

func (m *memBacking) Close() error {
	m.mu.Lock()
	m.b = nil
	m.mu.Unlock()
	return nil
}

// chunk is one sorted run of records in the file.
type chunk struct {
	pos      int64 // byte offset in the file
	n        int   // records
	min, max int64 // time offsets of its first and last record
	blocks   []block
}

// block is blockLen records of a chunk (fewer for its last) and their totals per protocol (D65,
// D35).
type block struct {
	first, last int64 // time offsets of its first and last record
	totals      protoTotals
	crc         uint32 // CRC-32C of its records as stored, to catch a damaged file (D66)
}

// castagnoli is CRC-32C, which current CPUs compute in hardware.
var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// protoTotals is packets and bytes per protocol, indexed by Proto.
type protoTotals = [ProtoICMP + 1]Bucket

// total adds up t's protocols.
func total(t *protoTotals) (b Bucket) {
	for _, p := range t {
		b.Packets += p.Packets
		b.Bytes += p.Bytes
	}
	return b
}

func (c *chunk) count(bi int) int64 { return int64(min(blockLen, c.n-bi*blockLen)) }

// blockCache keeps recently read blocks, least recently used evicted first.
type blockCache struct {
	mu    sync.Mutex
	lru   list.List // of *cached, front most recent
	byPos map[int64]*list.Element
}

type cached struct {
	pos  int64
	recs []record
}

func (bc *blockCache) get(pos int64) []record {
	bc.mu.Lock()
	defer bc.mu.Unlock()
	if e, ok := bc.byPos[pos]; ok {
		bc.lru.MoveToFront(e)
		return e.Value.(*cached).recs
	}
	return nil
}

func (bc *blockCache) put(pos int64, recs []record) {
	bc.mu.Lock()
	defer bc.mu.Unlock()
	if bc.byPos == nil {
		bc.byPos = map[int64]*list.Element{}
	}
	if _, ok := bc.byPos[pos]; ok {
		return
	}
	bc.byPos[pos] = bc.lru.PushFront(&cached{pos, recs})
	for bc.lru.Len() > cacheBlocks {
		e := bc.lru.Back()
		delete(bc.byPos, e.Value.(*cached).pos)
		bc.lru.Remove(e)
	}
}

func encodeRecords(dst []byte, recs []record) []byte {
	for _, r := range recs {
		dst = binary.LittleEndian.AppendUint64(dst, uint64(r.off))
		dst = binary.LittleEndian.AppendUint64(dst, r.frame)
		dst = binary.LittleEndian.AppendUint32(dst, r.size)
		dst = binary.LittleEndian.AppendUint32(dst, r.flow)
	}
	return dst
}

func decodeRecords(dst []record, b []byte) []record {
	for ; len(b) >= recordSize; b = b[recordSize:] {
		dst = append(dst, record{
			off:   int64(binary.LittleEndian.Uint64(b[0:8])),
			frame: binary.LittleEndian.Uint64(b[8:16]),
			size:  binary.LittleEndian.Uint32(b[16:20]),
			flow:  binary.LittleEndian.Uint32(b[20:24]),
		})
	}
	return dst
}

// sealChunk sorts recs by time and returns the chunk's directory entry (without pos) and its
// bytes. recs is reordered in place.
func sealChunk(recs []record, proto func(flow uint32) Proto) (chunk, []byte) {
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].off < recs[j].off })
	c := chunk{n: len(recs), min: recs[0].off, max: recs[len(recs)-1].off}
	enc := encodeRecords(make([]byte, 0, len(recs)*recordSize), recs)
	for i := 0; i < len(recs); i += blockLen {
		b := recs[i:min(i+blockLen, len(recs))]
		bl := block{first: b[0].off, last: b[len(b)-1].off, crc: crc32.Checksum(enc[i*recordSize:(i+len(b))*recordSize], castagnoli)}
		for _, r := range b {
			t := &bl.totals[proto(r.flow)]
			t.Packets++
			t.Bytes += int64(r.size)
		}
		c.blocks = append(c.blocks, bl)
	}
	return c, enc
}
