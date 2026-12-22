package engine

import "sync/atomic"

// SetTableCapsForTest lowers the caps on distinct endpoints, conversations and flows (D34) for
// captures opened from now on, so another package's test can fill a table without millions of
// flows; restore puts the caps back. Tests only, and not alongside a parallel test that opens
// captures: the gate refuses a call from a file that isn't a _test.go file.
func SetTableCapsForTest(endpoints, conversations, flows int) (restore func()) {
	saved := tableCaps
	tableCaps.endpoints, tableCaps.conversations, tableCaps.flows = endpoints, conversations, flows
	return func() { tableCaps = saved }
}

// indexHold, while set, is what captures opened from now on wait on before they index.
var indexHold atomic.Pointer[chan struct{}]

// HoldIndexingForTest makes captures opened from now on wait to index until release is called or
// the capture closes, so another package's test sees a capture still indexing however fast the
// machine (#31). Tests only, as SetTableCapsForTest: the gate refuses a call from a file that
// isn't a _test.go file.
func HoldIndexingForTest() (release func()) {
	hold := make(chan struct{})
	indexHold.Store(&hold)
	return func() {
		if indexHold.CompareAndSwap(&hold, nil) {
			close(hold)
		}
	}
}

// indexStall, while set, is what captures opened from now on wait on, cancelled or not.
var indexStall atomic.Pointer[chan struct{}]

// StallIndexingForTest is HoldIndexingForTest for an indexer that doesn't notice a cancel, as when a
// read hangs on a network share: until release is called, Cancel and Close of a capture opened from
// now on wait too (#82).
func StallIndexingForTest() (release func()) {
	stall := make(chan struct{})
	indexStall.Store(&stall)
	return func() {
		if indexStall.CompareAndSwap(&stall, nil) {
			close(stall)
		}
	}
}
