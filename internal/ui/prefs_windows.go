package ui

import (
	"runtime"

	"golang.org/x/sys/windows"
)

// settingsLockWait bounds the wait for another copy of PulseMap to finish with settings.json.
// Past it the lock is done without: a copy stuck on a slow disk doesn't stop this one saving.
const settingsLockWait = 2000 // ms

// lockSettings keeps every other PulseMap of this Windows session off settings.json until the
// returned function is called, on the same goroutine. Windows frees the lock of a process that dies.
func lockSettings() (unlock func()) {
	runtime.LockOSThread() // a mutex belongs to the thread that took it
	h, _ := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr(`Local\PulseMap-settings`))
	held := false
	if h != 0 {
		ev, err := windows.WaitForSingleObject(h, settingsLockWait)
		held = err == nil && (ev == windows.WAIT_OBJECT_0 || ev == windows.WAIT_ABANDONED)
	}
	return func() {
		if held {
			windows.ReleaseMutex(h)
		}
		if h != 0 {
			windows.CloseHandle(h)
		}
		runtime.UnlockOSThread()
	}
}
