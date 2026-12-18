package ui

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
	updates "github.com/GamehunterKaan/PulseMap/internal/update"
)

// Export and the hand-off to Wireshark (D122): "Export" writes the packets PulseMap shows
// (selected, matching the filter, in the window) to a file chosen in the Save dialog; "Open in
// Wireshark" writes them to the hand-off folder and opens that file in Wireshark. One export at a
// time, off the frame, with progress in the bar and a command to cancel it.

// exportJob is the export running, if any, and what its result needs.
type exportJob struct {
	running bool
	cancel  context.CancelFunc
	done    chan exportResult // one result per job
	ended   chan struct{}     // closed when the job's goroutine has returned
	picking atomic.Bool       // the Save dialog is up
	read    atomic.Int64      // progress: the capture's bytes read, of total
	total   atomic.Int64
	capture *engine.Capture // the capture it reads: a result for another is dropped
	view    *engine.View    // what it writes: the filtered view (held, see shared.held) or a selection of one
	retire  *engine.Capture // a capture replaced while the job was stopping: closed when it ends
}

// exportExitWait is how long closing the window waits for a cancelled export to stop. Past it
// the capture is left open for the process's exit, which is safer than closing it under a read.
var exportExitWait = 2 * time.Second

type exportResult struct {
	dst     string // "" if the user cancelled the dialog
	res     engine.ExportResult
	err     error
	handoff bool
	tried   []string // where Wireshark was looked for, if it wasn't found
}

// handoffs are the files given to Wireshark this run, and whether its process has ended.
type handoffs struct {
	mu    sync.Mutex
	files map[string]bool // path: Wireshark has exited
}

// handoffPrefix starts every hand-off file's name: the clean-up deletes nothing else (#18, 8).
const handoffPrefix = "pulsemap-handoff-"

// exportHooks are what tests replace: the dialog, the finder, the launcher and the folder.
type exportHooks struct {
	pickOpen       func(owner uintptr) (string, error) // the Open dialog, also replaced in tests
	pickSave       func(owner uintptr, name string) (string, error)
	findWireshark  func() (string, []string)
	startWireshark func(exe, file string) (wait func() error, err error)
	handoffDir     string
	// The update check's (D210): the check, opening a release page, dismissing a release.
	checkUpdate   func(ctx context.Context, dir, version string) (updates.Release, bool, error)
	openURL       func(url string) error
	shellOpen     func(uri string) error // the Default apps page (D219)
	dismissUpdate func(dir, version string) error
}

func defaultExportHooks() exportHooks {
	return exportHooks{
		pickOpen:      pickCapture,
		pickSave:      pickSave,
		findWireshark: findWireshark,
		startWireshark: func(exe, file string) (func() error, error) {
			cmd := wiresharkCmd(exe, file)
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd.Wait, nil
		},
		handoffDir:    handoffDir(),
		checkUpdate:   updates.Check,
		openURL:       openURL,
		shellOpen:     shellOpen,
		dismissUpdate: updates.Dismiss,
	}
}

// wiresharkCmd starts Wireshark with an argument list, unelevated (D122(5)), in its own folder
// rather than PulseMap's working folder (D147(8)).
func wiresharkCmd(exe, file string) *exec.Cmd {
	cmd := exec.Command(exe, file)
	cmd.Dir = filepath.Dir(exe)
	return cmd
}

// handoffDir is %LOCALAPPDATA%\PulseMap\handoff (D122(4)); "" if LOCALAPPDATA isn't an absolute path, so a
// relative folder is never cleaned.
func handoffDir() string {
	if d := os.Getenv("LOCALAPPDATA"); filepath.IsAbs(d) {
		return filepath.Join(d, "PulseMap", "handoff")
	}
	return ""
}

// exportable reports whether an export can start: a capture fully indexed (an unzoomed window
// is the span so far), no export running and no dialog or open under way.
func (v *View) exportable() bool {
	return v.capture != nil && !v.indexing() && !v.export.running && !v.choosing && v.opening == ""
}

func (v *View) exportCommands() []command {
	return []command{
		{title: "Export shown packets…", run: func() { v.startExport(false) }, ok: func() bool { return v.exportable() && v.sel.count() == 0 && !v.framesOnly() }},
		{title: "Export selected packets…", run: func() { v.startExport(false) }, ok: func() bool { return v.exportable() && (v.sel.count() > 0 || v.framesOnly()) }, onSelection: true},
		{title: "Export without decryption secrets…", run: func() { v.startExportWith(false, true) }, ok: v.exportable, onSelection: true},
		{title: "Open in Wireshark", run: func() { v.startExport(true) }, ok: v.exportable, onSelection: true},
		{title: "Cancel export", run: v.cancelExport, ok: func() bool { return v.export.running }},
	}
}

// exportView is what an export writes: the shown view, narrowed to the selection if there is one.
// findingFrames are the picked finding's ARP frames (D191(1)): what an export adds to its packets.
func (v *View) findingFrames() []uint64 {
	if f := v.selectedFinding(); f != nil {
		return f.Frames
	}
	return nil
}

// framesOnly reports whether the selection is a picked MAC finding with no subject: what is
// selected, and exported, is its ARP frames alone.
func (v *View) framesOnly() bool { return v.sel.count() == 0 && len(v.findingFrames()) > 0 }

func (v *View) exportView() *engine.View {
	view := v.view()
	if v.framesOnly() {
		return view.Select(engine.Selection{}) // no packets: the frames are added
	}
	if v.sel.count() == 0 {
		return view
	}
	var s engine.Selection
	v.sel.each(func(id uint32) {
		switch v.sel.kind {
		case selEndpoints:
			s.Endpoints = append(s.Endpoints, engine.EndpointID(id))
		case selConversations:
			s.Conversations = append(s.Conversations, engine.ConversationID(id))
		case selFlows:
			s.Flows = append(s.Flows, engine.FlowID(id))
		}
	})
	return view.Select(s)
}

// startExport asks where (or finds Wireshark) and exports, off the frame.
func (v *View) startExport(handoff bool) { v.startExportWith(handoff, false) }

// startExportWith is startExport, optionally leaving out pcapng decryption-secrets blocks
// (D147(5)): the same Save dialog, bar and result.
func (v *View) startExportWith(handoff, withoutSecrets bool) {
	switch {
	case v.capture == nil:
		return
	case v.indexing():
		v.notify("Wait for indexing to finish before exporting", roleWarning)
		return
	case v.export.running:
		v.notify("An export is already running", roleWarning)
		return
	case !v.exportable():
		return
	case handoff && v.hooks.handoffDir == "":
		v.notify("No hand-off folder: %LOCALAPPDATA% isn't set", roleWarning)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &v.export
	j.running, j.cancel, j.capture, j.view = true, cancel, v.capture, v.exportView()
	v.held = v.fview // what was shown when it started is written, whatever changes meanwhile
	j.done, j.ended = make(chan exportResult, 1), make(chan struct{})
	j.read.Store(0)
	j.total.Store(0)
	c, view, win, owner, hooks, name, path := v.capture, j.view, v.window(), v.owner, v.hooks, v.name, v.path
	frames := v.findingFrames()
	done, ended, wake := j.done, j.ended, v.redraw
	go func() {
		defer close(ended)
		r := exportResult{handoff: handoff}
		stem, ext := exportStem(name), captureExt(path)
		var exe string
		if handoff {
			if exe, r.tried = hooks.findWireshark(); exe == "" {
				done <- r
				wake()
				return
			}
			// The file is made now, under a name no other run can take, so a name the folder
			// refuses fails before the export pass (#18, 9).
			if r.err = os.MkdirAll(hooks.handoffDir, 0o755); r.err == nil {
				var f *os.File
				if f, r.err = os.CreateTemp(hooks.handoffDir, handoffPrefix+stem+"-*"+ext); r.err == nil {
					r.dst = f.Name()
					f.Close()
				}
			}
		} else {
			j.picking.Store(true)
			r.dst, r.err = hooks.pickSave(owner, stem+"-export"+ext)
			j.picking.Store(false)
		}
		if r.err == nil && r.dst != "" {
			r.res, r.err = c.Export(ctx, r.dst, view, win, engine.ExportOptions{WithoutSecrets: withoutSecrets, Frames: frames, Progress: func(read, total int64) {
				j.read.Store(read)
				j.total.Store(total)
				wake()
			}})
		}
		if handoff && r.err != nil && r.dst != "" {
			os.Remove(r.dst) // the empty file made for it
		}
		if handoff && r.err == nil {
			r.err = v.handoffs.start(hooks, exe, r.dst, wake)
		}
		done <- r
		wake()
	}()
}

// cancelExport stops the running export; the engine leaves no file behind.
func (v *View) cancelExport() {
	if v.export.running {
		v.export.cancel()
	}
}

// retireCapture cancels the running export, which reads the capture another is replacing, and
// gives the export that capture to close when it has stopped, so the frame never waits on a read
// (#18, 2b). It reports whether it did; if not, the caller closes the capture.
func (v *View) retireCapture() bool {
	if !v.export.running || v.export.capture != v.capture { // it reads an earlier one, already retired
		return false
	}
	v.export.cancel()
	v.export.retire = v.capture
	v.notify("Export cancelled: another capture opened", roleMuted)
	return true
}

// stopExportAtExit cancels the running export and waits for it, at most exportExitWait. It
// reports whether the export has stopped, so the capture may be closed.
func (v *View) stopExportAtExit() bool {
	if !v.export.running {
		return true
	}
	v.export.cancel()
	select {
	case <-v.export.ended:
		v.receiveExport()
		return true
	case <-time.After(exportExitWait):
		return false
	}
}

// endExport releases what the export held: its selection view, and a filtered view no longer
// shown.
func (v *View) endExport() {
	j := &v.export
	j.running = false
	j.cancel()
	if j.view != v.held {
		j.view.Release() // a selection view; Release on the capture's own does nothing
	}
	if v.held != nil && v.held != v.fview {
		v.held.Release()
	}
	v.held, j.view = nil, nil
}

// receiveExport says what an export did, in the bar.
func (v *View) receiveExport() {
	j := &v.export
	if !j.running {
		return
	}
	var r exportResult
	select {
	case r = <-j.done:
	default:
		return
	}
	v.endExport()
	if j.retire != nil {
		j.retire.Close()
		j.retire = nil
	}
	if j.capture != v.capture {
		return
	}
	packets := fmt.Sprintf("%d packets", r.res.Packets)
	if r.res.Packets == 1 {
		packets = "1 packet"
	}
	switch {
	case r.handoff && r.tried != nil:
		v.notify("Wireshark wasn't found in "+orList(r.tried), roleWarning)
	case errors.Is(r.err, context.Canceled):
		v.notify("Export cancelled", roleMuted)
	case errors.Is(r.err, engine.ErrCaptureInUse): // D147(4)
		v.notify("Can't export while another program is writing "+v.name+": close it and try again", roleWarning)
	case r.err != nil:
		v.notify("Export failed: "+strings.TrimPrefix(r.err.Error(), "export: "), roleWarning)
	case r.dst == "": // the dialog was cancelled
	case r.handoff:
		v.notify(secrets("Opened "+packets+" in Wireshark", r.res.Secrets))
	default:
		v.notify(secrets("Exported "+packets+" to "+filepath.Base(r.dst), r.res.Secrets))
	}
}

// orList writes a, b or c.
func orList(s []string) string {
	if len(s) < 2 {
		return strings.Join(s, "")
	}
	return strings.Join(s[:len(s)-1], ", ") + " or " + s[len(s)-1]
}

// secrets adds D122(2)'s warning when decryption secrets were copied.
func secrets(s string, has bool) (string, colorRole) {
	if has {
		return s + " · includes decryption secrets", roleWarning
	}
	return s, roleMuted
}

// exportProgress is the running export's fraction, for the bar.
func (v *View) exportProgress() (float32, bool) {
	if !v.export.running || v.export.picking.Load() {
		return 0, false
	}
	if t := v.export.total.Load(); t > 0 {
		return float32(v.export.read.Load()) / float32(t), true
	}
	return 0, true
}

// exportStem is the capture's name, without its extension, made safe for a file name (#18, 9):
// letters, digits, space, '.', '_' and '-' are kept, anything else becomes '_' (a ':' would
// name an alternate data stream), and it is cut to 80 characters.
func exportStem(name string) string {
	stem := []rune(strings.TrimSuffix(name, filepath.Ext(name)))
	for i, r := range stem {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" ._-", r) {
			stem[i] = '_'
		}
	}
	s := strings.Trim(string(stem[:min(len(stem), 80)]), " .")
	if s == "" {
		return "capture"
	}
	return s
}

// captureExt is the extension for the capture's format, read from its first bytes: an export is
// in the source's format whatever the source's name says (#18, 9).
func captureExt(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ".pcap"
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err == nil && binary.BigEndian.Uint32(magic[:]) == 0x0a0d0d0a {
		return ".pcapng"
	}
	return ".pcap"
}

// start opens file in Wireshark and notes when it exits.
func (h *handoffs) start(hooks exportHooks, exe, file string, wake func()) error {
	wait, err := hooks.startWireshark(exe, file)
	if err != nil {
		os.Remove(file)
		return fmt.Errorf("couldn't start Wireshark: %w", err)
	}
	h.mu.Lock()
	if h.files == nil {
		h.files = map[string]bool{}
	}
	h.files[file] = false
	h.mu.Unlock()
	go func() {
		wait()
		h.mu.Lock()
		h.files[file] = true
		h.mu.Unlock()
	}()
	return nil
}

// cleanAtExit deletes the hand-off files whose Wireshark has exited (D122(4)); the rest are
// left for the next start, since Wireshark may not have opened them yet.
func (h *handoffs) cleanAtExit() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for f, exited := range h.files {
		if exited && os.Remove(f) == nil {
			delete(h.files, f)
		}
	}
}

// cleanHandoffDir deletes what earlier runs handed off, skipping a file Wireshark still holds:
// Windows refuses to delete it (spike S23). Only its own files go (#18, 8): hand-off files and
// export leftovers, at least a minute old, so another PulseMap's file that Wireshark hasn't
// opened yet stays; and nothing when the folder is a link or junction to somewhere else.
func cleanHandoffDir(dir string) {
	if dir == "" {
		return
	}
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() || st.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() || !strings.HasPrefix(n, handoffPrefix) && !strings.HasPrefix(n, ".pulsemap-export-") {
			continue
		}
		if st, err := e.Info(); err == nil && time.Since(st.ModTime()) >= handoffGrace {
			os.Remove(filepath.Join(dir, n))
		}
	}
}

// handoffGrace is how old a hand-off file must be before a start deletes it.
const handoffGrace = time.Minute

// notice is a short message in the bar in place of the capture's status, for a while (D122).
type notice struct {
	text  string
	role  colorRole
	until time.Time // zero: from the next frame
}

const noticeFor = 8 * time.Second

func (v *View) notify(s string, role colorRole) { v.notice = notice{text: s, role: role} }
