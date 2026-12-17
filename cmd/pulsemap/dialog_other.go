//go:build !windows

package main

import (
	"fmt"
	"os"
)

// showCrash says on stderr what the Windows build shows in a dialog. Tests replace it.
var showCrash = func(text string) { fmt.Fprintln(os.Stderr, text) }
