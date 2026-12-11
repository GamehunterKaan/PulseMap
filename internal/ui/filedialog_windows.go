package ui

import (
	"errors"
	"runtime"
	"strconv"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// The Windows open-file dialog through the standard library's syscall (D59, spike S18): no cgo
// and no new module.

var (
	comdlg32             = syscall.NewLazyDLL("comdlg32.dll")
	getOpenFileNameW     = comdlg32.NewProc("GetOpenFileNameW")
	commDlgExtendedError = comdlg32.NewProc("CommDlgExtendedError")
)

// openFileNameW is OPENFILENAMEW from commdlg.h.
type openFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

const (
	ofnNoChangeDir   = 0x8
	ofnPathMustExist = 0x800
	ofnFileMustExist = 0x1000
	ofnExplorer      = 0x80000
)

// utf16z encodes s with a terminating NUL; unlike syscall.UTF16FromString, s may hold NULs,
// which separate the filter's entries.
func utf16z(s string) []uint16 { return append(utf16.Encode([]rune(s)), 0) }

// pickCapture shows the open dialog, owned by the window owner (0 for none), and blocks until
// the user chooses. It returns "" if they cancel. Call it off the frame goroutine.
func pickCapture(owner uintptr) (string, error) {
	runtime.LockOSThread() // the dialog runs a message loop on this thread
	defer runtime.UnlockOSThread()
	filter := utf16z("Captures (*.pcap, *.pcapng, *.cap)\x00*.pcap;*.pcapng;*.cap\x00All files (*.*)\x00*.*\x00")
	title := utf16z("Open capture")
	buf := make([]uint16, 32768)
	ofn := openFileNameW{
		hwndOwner:   owner,
		lpstrFilter: &filter[0],
		lpstrFile:   &buf[0],
		nMaxFile:    uint32(len(buf)),
		lpstrTitle:  &title[0],
		flags:       ofnFileMustExist | ofnPathMustExist | ofnExplorer | ofnNoChangeDir,
	}
	ofn.lStructSize = uint32(unsafe.Sizeof(ofn))
	if r, _, _ := getOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn))); r == 0 {
		if code, _, _ := commDlgExtendedError.Call(); code != 0 {
			return "", errors.New("the file dialog failed (code " + strconv.Itoa(int(code)) + ")")
		}
		return "", nil
	}
	return syscall.UTF16ToString(buf), nil
}
