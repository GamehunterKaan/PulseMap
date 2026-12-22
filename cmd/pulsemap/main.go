// Command pulsemap is the PulseMap desktop app (SPEC §8).
//
//	pulsemap [--at time] [--filter expr] [capture]
//	pulsemap --version
//
// Flags may come before or after the capture.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"gioui.org/app"

	"github.com/GamehunterKaan/PulseMap/internal/ui"
)

type options struct {
	capture, at, filter string
	atSet, filterSet    bool
	version             bool
}

// parseArgs reads the command line, taking flags before and after the capture (D123): Go's flag
// package stops at the first argument that isn't a flag.
func parseArgs(args []string) (options, error) {
	var o options
	fs := flag.NewFlagSet("pulsemap", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pulsemap [--at time] [--filter expr] [capture.pcap | capture.pcapng]")
		fmt.Fprintln(os.Stderr, "  --at      place the playhead: seconds (90), m:ss (1:30), h:mm:ss.s, or an RFC 3339 time")
		fmt.Fprintln(os.Stderr, "  --filter  apply a filter, such as \"tcp and host 10.0.0.1\"")
		fmt.Fprintln(os.Stderr, "  --version print the version and exit")
	}
	fs.Func("at", "place the playhead", func(s string) error { o.at, o.atSet = s, true; return nil })
	fs.Func("filter", "apply a filter", func(s string) error { o.filter, o.filterSet = s, true; return nil })
	fs.BoolVar(&o.version, "version", false, "print the version and exit")
	for {
		if err := fs.Parse(args); err != nil {
			return o, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return o, nil
		}
		if o.capture != "" {
			fs.Usage()
			return o, fmt.Errorf("one capture at a time: %q and %q", o.capture, args[0])
		}
		o.capture, args = args[0], args[1:]
	}
}

func main() {
	ui.RestrictDLLSearch() // first: later bare-name DLL loads search System32 only (D230, #35)
	if logPath, ok := os.LookupEnv(monitorEnv); ok {
		monitor(os.Stdin, logPath)
		return
	}
	detachConsole := attachConsole()
	o, err := parseArgs(os.Args[1:])
	if err == flag.ErrHelp {
		return // the usage is printed
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pulsemap:", err)
		os.Exit(2)
	}
	if o.version {
		fmt.Println("pulsemap", version)
		return
	}
	if (o.atSet || o.filterSet) && o.capture == "" {
		fmt.Fprintln(os.Stderr, "pulsemap: --at and --filter need a capture")
		os.Exit(2)
	}
	logPath := startLog()
	watchCrashes(logPath)
	v := ui.NewView(ui.NewTheme(ui.DarkPalette))
	if dir, err := ui.ConfigDir(); err == nil {
		v.UseConfigDir(dir)
		v.UseUpdates(dir, version) // update.json beside settings.json (D199, D210)
	} else {
		log.Println("pulsemap: no settings folder, the layout won't be saved:", err)
	}
	if dir, err := ui.IndexDir(); err == nil {
		v.UseCacheDir(dir)
	} else {
		v.UseCacheDir("") // no folder: captures open uncached and the bar says so
	}
	// A bad --at or --filter is shown in the window as well, and the window still opens (D120).
	if o.atSet {
		if err := v.StartAt(o.at); err != nil {
			log.Println("pulsemap:", err)
		}
	}
	if o.filterSet {
		if err := v.StartFilter(o.filter); err != nil {
			log.Println("pulsemap: --filter:", err)
		}
	}
	detachConsole() // the start-up messages are printed; later ones go to the log only (#92)
	go func() {
		// A capture that fails to open is explained in the window, not on a console.
		if err := ui.Run(v, o.capture); err != nil {
			windowFailed(err, logPath)
			os.Exit(1)
		}
		os.Exit(0)
	}()
	app.Main()
}
