//go:build !windows

package main

// attachConsole has nothing to do outside Windows: stderr is wherever the program was started.
func attachConsole() (detach func()) { return func() {} }
