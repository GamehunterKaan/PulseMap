package update

import (
	"errors"
	"sync"
	"syscall"
	"unsafe"
)

// The WinHTTP calls behind proxy.go (D165): the user's proxy settings and a PAC file's answer.
// Nothing else here decides anything; proxy.go orders, parses and bounds what these return.

var (
	kernel32       = syscall.NewLazyDLL("kernel32.dll") // a KnownDLL: Go loads it from System32
	loadLibraryExW = kernel32.NewProc("LoadLibraryExW")
	globalFree     = kernel32.NewProc("GlobalFree")

	winhttpOnce sync.Once
	winhttp     *syscall.DLL
	winhttpErr  error
)

// loadWinHTTP loads winhttp.dll from System32 only, its own imports too. syscall.NewLazyDLL would
// search the exe's folder first, where a planted winhttp.dll could wait.
func loadWinHTTP() (*syscall.DLL, error) {
	winhttpOnce.Do(func() {
		const loadLibrarySearchSystem32 = 0x800
		name, _ := syscall.UTF16PtrFromString("winhttp.dll")
		h, _, err := loadLibraryExW.Call(uintptr(unsafe.Pointer(name)), 0, loadLibrarySearchSystem32)
		if h == 0 {
			winhttpErr = err
			return
		}
		winhttp = &syscall.DLL{Name: "winhttp.dll", Handle: syscall.Handle(h)}
	})
	return winhttp, winhttpErr
}

// WINHTTP_CURRENT_USER_IE_PROXY_CONFIG
type ieProxyConfig struct {
	autoDetect    int32
	autoConfigURL *uint16
	proxy         *uint16
	proxyBypass   *uint16
}

// WINHTTP_AUTOPROXY_OPTIONS
type autoProxyOptions struct {
	flags                 uint32
	autoDetectFlags       uint32
	autoConfigURL         *uint16
	reserved              uintptr
	reserved2             uint32
	autoLogonIfChallenged int32 // always FALSE: TRUE sends the user's credentials to the PAC's host
}

// WINHTTP_PROXY_INFO
type proxyInfo struct {
	accessType  uint32
	proxy       *uint16
	proxyBypass *uint16
}

func readWindowsProxy() (windowsProxy, error) {
	d, err := loadWinHTTP()
	if err != nil {
		return windowsProxy{}, err
	}
	get, err := d.FindProc("WinHttpGetIEProxyConfigForCurrentUser")
	if err != nil {
		return windowsProxy{}, err
	}
	var c ieProxyConfig
	if r, _, err := get.Call(uintptr(unsafe.Pointer(&c))); r == 0 {
		return windowsProxy{}, err
	}
	defer free(c.autoConfigURL, c.proxy, c.proxyBypass)
	return windowsProxy{
		autoDetect: c.autoDetect != 0,
		pacURL:     text(c.autoConfigURL),
		proxy:      text(c.proxy),
		bypass:     text(c.proxyBypass),
	}, nil
}

// runPAC asks WinHTTP what the PAC file at pacURL says for target: a proxy list, or "DIRECT". The
// script runs in WinHTTP's auto-proxy service, never in this process; nothing is cached, and no
// credentials are offered to the PAC's host.
func runPAC(pacURL, target string) (string, error) {
	const (
		accessTypeNoProxy   = 1
		autoProxyConfigURL  = 0x00000002
		noCacheClient       = 0x00080000
		noCacheService      = 0x00100000
		runOutOfProcessOnly = 0x00020000
		timeoutMs           = 5000
	)
	d, err := loadWinHTTP()
	if err != nil {
		return "", err
	}
	var procs [4]*syscall.Proc
	for i, name := range []string{"WinHttpOpen", "WinHttpCloseHandle", "WinHttpSetTimeouts", "WinHttpGetProxyForUrl"} {
		if procs[i], err = d.FindProc(name); err != nil {
			return "", err
		}
	}
	open, closeHandle, setTimeouts, getProxy := procs[0], procs[1], procs[2], procs[3]
	agent, _ := syscall.UTF16PtrFromString("PulseMap")
	session, _, err := open.Call(uintptr(unsafe.Pointer(agent)), accessTypeNoProxy, 0, 0, 0)
	if session == 0 {
		return "", err
	}
	defer closeHandle.Call(session)
	setTimeouts.Call(session, timeoutMs, timeoutMs, timeoutMs, timeoutMs)
	pac, err := syscall.UTF16PtrFromString(pacURL)
	if err != nil {
		return "", err
	}
	u, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return "", err
	}
	opts := autoProxyOptions{flags: autoProxyConfigURL | noCacheClient | noCacheService | runOutOfProcessOnly, autoConfigURL: pac}
	var info proxyInfo
	if r, _, err := getProxy.Call(session, uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(&opts)), uintptr(unsafe.Pointer(&info))); r == 0 {
		return "", err
	}
	defer free(info.proxy, info.proxyBypass)
	if info.accessType == accessTypeNoProxy {
		return "DIRECT", nil
	}
	if info.proxy == nil {
		return "", errors.New("update: the PAC file named no proxy")
	}
	return text(info.proxy), nil
}

// text copies a NUL-terminated UTF-16 string WinHTTP returned, reading at most maxProxyAnswer+1
// characters: a longer one comes back too long, and the parsers refuse it.
func text(p *uint16) string {
	if p == nil {
		return ""
	}
	n := 0
	for n <= maxProxyAnswer && *(*uint16)(unsafe.Add(unsafe.Pointer(p), 2*n)) != 0 {
		n++
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n))
}

// free returns WinHTTP's strings with GlobalFree, as its documentation asks.
func free(ps ...*uint16) {
	for _, p := range ps {
		if p != nil {
			globalFree.Call(uintptr(unsafe.Pointer(p)))
		}
	}
}
