// Command pulsemap is the PulseMap desktop app (SPEC §8).
//
//	pulsemap [capture]
package main

import (
	"flag"
	"fmt"
	"os"

	"gioui.org/app"

	"github.com/GamehunterKaan/PulseMap/internal/ui"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pulsemap [capture.pcap | capture.pcapng]")
	}
	flag.Parse()
	if flag.NArg() > 1 {
		flag.Usage()
		os.Exit(2)
	}
	v := ui.NewView(ui.NewTheme(ui.DarkPalette))
	if dir, err := ui.ConfigDir(); err == nil {
		v.UseConfigDir(dir)
	} else {
		fmt.Fprintln(os.Stderr, "pulsemap: no settings folder, the layout won't be saved:", err)
	}
	if dir, err := ui.IndexDir(); err == nil {
		v.UseCacheDir(dir)
	} else {
		v.UseCacheDir("") // no folder: captures open uncached and the bar says so
	}
	go func() {
		// A capture that fails to open is explained in the window, not on a console.
		if err := ui.Run(v, flag.Arg(0)); err != nil {
			fmt.Fprintln(os.Stderr, "pulsemap:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}()
	app.Main()
}
