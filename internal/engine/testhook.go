package engine

// SetTableCapsForTest lowers the caps on distinct endpoints, conversations and flows (D34) for
// captures opened from now on, so another package's test can fill a table without millions of
// flows; restore puts the caps back. Tests only, and not alongside a parallel test that opens
// captures: the gate refuses a call from a file that isn't a _test.go file.
func SetTableCapsForTest(endpoints, conversations, flows int) (restore func()) {
	saved := tableCaps
	tableCaps.endpoints, tableCaps.conversations, tableCaps.flows = endpoints, conversations, flows
	return func() { tableCaps = saved }
}
