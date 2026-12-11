//go:build !windows

package ui

import "gioui.org/io/event"

func (v *View) platformEvent(event.Event) {}
