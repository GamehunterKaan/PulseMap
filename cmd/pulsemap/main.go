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
	v := ui.NewView(ui.NewTheme(ui.DefaultPalette, ui.DefaultStyle))
	if flag.NArg() == 1 {
		// A failure is shown in the window, which explains it better than a console.
		_ = v.Open(flag.Arg(0))
	}
	go func() {
		if err := ui.Run(v); err != nil {
			fmt.Fprintln(os.Stderr, "pulsemap:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}()
	app.Main()
}
