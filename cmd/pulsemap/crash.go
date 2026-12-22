package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"runtime/debug"
)

// monitorEnv, set to the log's path, makes the exe run as the crash monitor of the PulseMap that
// started it (D160).
const monitorEnv = "PULSEMAP_CRASH_MONITOR"

// watchCrashes starts a second copy of the exe as the crash monitor and points the runtime's crash
// output at it. A panic on any goroutine, or a fatal runtime error, ends this process wherever it
// happens, and recover can't catch one on a goroutine the app didn't start; the runtime writes it
// to the monitor before the process dies, and the monitor logs it and shows the dialog (D18,
// D160). A clean exit, or the process being killed, closes the pipe with nothing written, and the
// monitor ends silently. If the monitor can't start, the app runs on without it.
func watchCrashes(logPath string) {
	exe, err := os.Executable()
	if err != nil {
		log.Printf("pulsemap: no crash dialog: %v", err)
		return
	}
	r, w, err := os.Pipe()
	if err != nil {
		log.Printf("pulsemap: no crash dialog: %v", err)
		return
	}
	defer w.Close() // SetCrashOutput keeps its own copy
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), monitorEnv+"="+logPath)
	cmd.Stdin = r
	err = cmd.Start()
	r.Close()
	if err == nil {
		err = debug.SetCrashOutput(w, debug.CrashOptions{})
	}
	if err != nil {
		log.Printf("pulsemap: no crash dialog: %v", err)
		return
	}
	go cmd.Wait() // release the monitor's handle if it ever ends first
}

// monitor is the crash monitor's whole life: it waits for the app's crash output on in, and if
// any comes, appends it to the log at logPath and shows the crash dialog with that path.
func monitor(in io.Reader, logPath string) {
	crash, _ := io.ReadAll(in)
	if len(crash) == 0 {
		return
	}
	if f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0); logPath != "" && err == nil {
		fmt.Fprintf(f, "pulsemap: crashed:\n%s", crash)
		f.Close()
	} else {
		logPath = ""
	}
	stopped("PulseMap stopped because of an error it didn't expect.", logPath)
}

// windowFailed logs and shows why the window failed, for example because Direct3D couldn't start:
// a clean exit to the crash monitor, which says nothing (#99).
func windowFailed(err error, logPath string) {
	log.Println("pulsemap:", err)
	stopped("PulseMap stopped because its window failed:\n"+err.Error(), logPath)
}

// stopped shows why the app stopped and where its log is, "" for none.
func stopped(why, logPath string) {
	if logPath != "" {
		why += "\n\nWhat happened is written in the log:\n" + logPath +
			"\n\nPlease attach that file if you report this at github.com/GamehunterKaan/PulseMap/issues."
	} else {
		why += "\n\nNo log could be written. Please report this at github.com/GamehunterKaan/PulseMap/issues."
	}
	showCrash(why)
}
