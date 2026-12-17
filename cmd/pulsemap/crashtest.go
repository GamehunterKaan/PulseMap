//go:build crashtest

package main

import (
	"os"
	"time"
)

// Built with -tags crashtest, the app panics on a goroutine 5 s after it starts: the hand check of
// the crash dialog (D160). Release builds never have this tag.
func init() {
	if _, ok := os.LookupEnv(monitorEnv); ok {
		return
	}
	go func() {
		time.Sleep(5 * time.Second)
		panic("crash test: built with -tags crashtest")
	}()
}
