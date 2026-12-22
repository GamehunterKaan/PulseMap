package update

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// The proxy for the check (D165, #33): HTTPS_PROXY from the environment when it is set; otherwise
// Windows' own settings, the user's PAC file and then the user's static proxy; otherwise none.
// Auto-detection (WPAD) is not used. Whatever goes wrong while finding one means going direct.
// A proxy that wants a sign-in fails the check silently: the only credentials ever sent are the
// ones the user put in HTTPS_PROXY itself (http://user:password@proxy:8080).

// windowsProxy is what Windows' per-user settings say, as WinHTTP reports them.
type windowsProxy struct {
	autoDetect bool   // "Automatically detect settings"; not used (D165)
	pacURL     string // "Use setup script"
	proxy      string // "Use a proxy server": "host:port" or "http=…;https=…"
	bypass     string // its exceptions, ";"-separated, "<local>" for names without a dot
}

// Settable by tests: the WinHTTP calls (proxy_windows.go), the environment and the deadline.
var (
	systemSettings = readWindowsProxy // () (windowsProxy, error)
	systemPAC      = runPAC           // (pacURL, target string) (string, error)
	getenv         = os.Getenv        // HTTPS_PROXY's presence
	envProxy       = func(r *http.Request) (*url.URL, error) { return http.ProxyFromEnvironment(r) }
	lookupDeadline = 5 * time.Second
)

const maxProxyAnswer = 4096

// findProxy returns the proxy for target, or nil for none. It never blocks past lookupDeadline
// and never fails: a lookup that errs, panics or takes too long means none. A fault inside
// winhttp.dll itself can't be recovered and would end PulseMap (D331).
func findProxy(ctx context.Context, target *url.URL) *url.URL {
	if getenv("HTTPS_PROXY") != "" || getenv("https_proxy") != "" {
		p, err := envProxy(&http.Request{URL: target})
		if err != nil {
			return nil
		}
		return p
	}
	settings, pac := systemSettings, systemPAC // read once: an abandoned lookup outlives this call
	found := make(chan *url.URL, 1)
	go func() {
		defer func() {
			if recover() != nil {
				found <- nil
			}
		}()
		debug.SetPanicOnFault(true) // a fault reading the strings WinHTTP returned becomes a panic, recovered above
		found <- windowsProxyFor(target, settings, pac)
	}()
	ctx, cancel := context.WithTimeout(ctx, lookupDeadline)
	defer cancel()
	select {
	case p := <-found:
		return p
	case <-ctx.Done():
		return nil // the lookup is abandoned; it ends on WinHTTP's own timeouts
	}
}

// windowsProxyFor walks Windows' settings in order: the PAC file, then the static proxy.
func windowsProxyFor(target *url.URL, settings func() (windowsProxy, error), pac func(pacURL, target string) (string, error)) *url.URL {
	s, err := settings()
	if err != nil {
		return nil
	}
	if s.pacURL != "" {
		if answer, err := pac(s.pacURL, target.String()); err == nil {
			if p, ok := firstProxy(answer); ok {
				return p
			}
			if isDirect(answer) {
				return nil
			}
		}
	}
	if s.proxy != "" && !bypassed(s.bypass, target.Hostname()) {
		p, _ := staticProxy(s.proxy, target.Scheme)
		return p
	}
	return nil
}

// isDirect: a PAC answer of no proxy at all ("" or "DIRECT").
func isDirect(answer string) bool {
	a := strings.TrimSpace(answer)
	return a == "" || strings.EqualFold(a, "DIRECT")
}

// firstProxy reads a PAC answer as WinHTTP gives it, "a:8080;b:8080" (spaces also separate),
// and takes its first entry, which must be a plain host:port.
func firstProxy(answer string) (*url.URL, bool) {
	if len(answer) > maxProxyAnswer {
		return nil, false
	}
	f := strings.FieldsFunc(answer, func(r rune) bool { return r == ';' || r == ' ' || r == '\t' })
	if len(f) == 0 {
		return nil, false
	}
	return hostPort(f[0])
}

// staticProxy reads the "Use a proxy server" setting: one "host:port" for every scheme, or
// "scheme=host:port" entries, of which the target scheme's is used.
func staticProxy(setting, scheme string) (*url.URL, bool) {
	if len(setting) > maxProxyAnswer {
		return nil, false
	}
	for _, e := range strings.FieldsFunc(setting, func(r rune) bool { return r == ';' || r == ' ' }) {
		k, v, named := strings.Cut(e, "=")
		if !named {
			return hostPort(e)
		}
		if strings.EqualFold(k, scheme) {
			return hostPort(v)
		}
	}
	return nil, false
}

// hostPort accepts only "host:port" or "http://host:port" (an optional trailing "/"): a name or
// address without userinfo, path or query, and a port 1–65535. The result is an http proxy.
func hostPort(s string) (*url.URL, bool) {
	s = strings.TrimSuffix(strings.TrimPrefix(s, "http://"), "/")
	host, port, ok := strings.Cut(s, ":")
	if strings.HasPrefix(s, "[") { // [v6]:port
		end := strings.Index(s, "]:")
		if end < 2 { // no "]:", or nothing between the brackets
			return nil, false
		}
		host, port, ok = s[:end+1], s[end+2:], true
		if strings.Trim(host[1:end], "0123456789abcdefABCDEF:.") != "" {
			return nil, false
		}
	} else if strings.Trim(host, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-") != "" {
		return nil, false
	}
	n, err := strconv.Atoi(port)
	if !ok || host == "" || len(host) > 255 || err != nil || n < 1 || n > 65535 || port != strconv.Itoa(n) {
		return nil, false
	}
	return &url.URL{Scheme: "http", Host: host + ":" + port}, true
}

// bypassed says whether host is in the proxy's exceptions: entries separated by ";" or spaces,
// "*" wildcards, case ignored, and "<local>" for a name without a dot.
func bypassed(list, host string) bool {
	if len(list) > maxProxyAnswer {
		return false
	}
	host = strings.ToLower(host)
	for _, e := range strings.FieldsFunc(strings.ToLower(list), func(r rune) bool { return r == ';' || r == ' ' }) {
		if e == "<local>" && !strings.Contains(host, ".") || wildcard(e, host) {
			return true
		}
	}
	return false
}

// wildcard matches s against pattern p, where "*" stands for any run of characters.
func wildcard(p, s string) bool {
	parts := strings.Split(p, "*")
	if len(parts) == 1 {
		return p == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}
