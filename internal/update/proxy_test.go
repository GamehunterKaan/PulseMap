package update

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sync/atomic"
	"testing"
	"time"
)

// noProxy makes the test see no environment proxy and no Windows settings, so no test reads the
// machine's proxy or starts a lookup on the developer's network.
func noProxy(t *testing.T) {
	t.Helper()
	oldS, oldP, oldE, oldX, oldD := systemSettings, systemPAC, getenv, envProxy, lookupDeadline
	systemSettings = func() (windowsProxy, error) { return windowsProxy{}, nil }
	systemPAC = func(string, string) (string, error) { return "", errors.New("no PAC in tests") }
	getenv = func(string) string { return "" }
	t.Cleanup(func() { systemSettings, systemPAC, getenv, envProxy, lookupDeadline = oldS, oldP, oldE, oldX, oldD })
}

var github, _ = url.Parse("https://api.github.com/repos/GamehunterKaan/PulseMap/releases/latest")

// The order: the environment when set (Windows not asked); then the PAC file, whose DIRECT means
// none; a PAC that fails or answers nonsense falls to the static proxy and its exceptions;
// auto-detection alone is not used; a settings failure means none.
func TestProxyOrder(t *testing.T) {
	envURL, _ := url.Parse("http://envproxy:3128")
	for _, tc := range []struct {
		name     string
		env      string
		settings windowsProxy
		settErr  error
		pac      string
		pacErr   error
		want     string // "" for none
		askWin   bool
		askPAC   bool
	}{
		{name: "environment", env: "http://envproxy:3128", settings: windowsProxy{proxy: "win:8080"}, want: "envproxy:3128"},
		{name: "PAC", settings: windowsProxy{pacURL: "http://pac/p.pac", proxy: "win:8080"}, pac: "pac1:8080;pac2:8080", want: "pac1:8080", askWin: true, askPAC: true},
		{name: "PAC says DIRECT", settings: windowsProxy{pacURL: "http://pac/p.pac", proxy: "win:8080"}, pac: "DIRECT", askWin: true, askPAC: true},
		{name: "PAC fails", settings: windowsProxy{pacURL: "http://pac/p.pac", proxy: "win:8080"}, pacErr: errors.New("12167"), want: "win:8080", askWin: true, askPAC: true},
		{name: "PAC nonsense", settings: windowsProxy{pacURL: "http://pac/p.pac", proxy: "win:8080"}, pac: "user:pw@evil:80", want: "win:8080", askWin: true, askPAC: true},
		{name: "static", settings: windowsProxy{proxy: "http=web:80;https=secure:8443"}, want: "secure:8443", askWin: true},
		{name: "static bypassed", settings: windowsProxy{proxy: "win:8080", bypass: "<local>;*.github.com"}, askWin: true},
		{name: "auto-detect only", settings: windowsProxy{autoDetect: true}, askWin: true},
		{name: "settings fail", settErr: errors.New("no"), askWin: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			noProxy(t)
			var askedWin, askedPAC bool
			getenv = func(k string) string {
				if k == "HTTPS_PROXY" {
					return tc.env
				}
				return ""
			}
			envProxy = func(*http.Request) (*url.URL, error) { return envURL, nil }
			systemSettings = func() (windowsProxy, error) { askedWin = true; return tc.settings, tc.settErr }
			systemPAC = func(pacURL, target string) (string, error) {
				askedPAC = true
				if pacURL != tc.settings.pacURL || target != github.String() {
					t.Errorf("PAC asked %q for %q", pacURL, target)
				}
				return tc.pac, tc.pacErr
			}
			p := findProxy(context.Background(), github)
			got := ""
			if p != nil {
				got = p.Host
			}
			if got != tc.want || askedWin != tc.askWin || askedPAC != tc.askPAC {
				t.Errorf("proxy %q (asked Windows %v, PAC %v), want %q (%v, %v)", got, askedWin, askedPAC, tc.want, tc.askWin, tc.askPAC)
			}
		})
	}
}

// A lookup that hangs is abandoned at the deadline, and one that panics means no proxy.
func TestLookupNeverBlocksOrCrashes(t *testing.T) {
	noProxy(t)
	lookupDeadline = 50 * time.Millisecond
	release := make(chan struct{})
	defer close(release)
	systemSettings = func() (windowsProxy, error) { <-release; return windowsProxy{proxy: "late:8080"}, nil }
	start := time.Now()
	if p := findProxy(context.Background(), github); p != nil || time.Since(start) > 2*time.Second {
		t.Errorf("hung lookup: %v after %v", p, time.Since(start))
	}
	systemSettings = func() (windowsProxy, error) { panic("fault") }
	if p := findProxy(context.Background(), github); p != nil {
		t.Errorf("panicking lookup: %v", p)
	}
}

func TestProxyParsers(t *testing.T) {
	for s, want := range map[string]string{
		"proxy:8080": "proxy:8080", "http://proxy:8080/": "proxy:8080", "10.0.0.1:3128": "10.0.0.1:3128",
		"[::1]:3128": "[::1]:3128", "user:pw@proxy:8080": "", "proxy": "", "proxy:0": "", "proxy:65536": "",
		"proxy:08080": "", "https://proxy:443": "", "proxy:80/path": "", "pro xy:80": "", "[::1]": "", "[x]:80": "",
	} {
		got := ""
		if p, ok := hostPort(s); ok {
			got = p.Host
			if p.Scheme != "http" || p.User != nil {
				t.Errorf("%q: %v", s, p)
			}
		}
		if got != want {
			t.Errorf("hostPort(%q) = %q, want %q (\"\" for refused)", s, got, want)
		}
	}
	for setting, want := range map[string]string{"web:80": "web:80", "http=web:80;https=sec:443": "sec:443", "http=web:80": "", "socks=s:1080": "", "HTTPS=sec:443": "sec:443"} {
		got := ""
		if p, ok := staticProxy(setting, "https"); ok {
			got = p.Host
		}
		if got != want {
			t.Errorf("staticProxy(%q) = %q, want %q (\"\" for refused)", setting, got, want)
		}
	}
	for _, tc := range []struct {
		list, host string
		want       bool
	}{
		{"<local>", "intranet", true}, {"<local>", "api.github.com", false}, {"*.github.com", "API.GitHub.com", true},
		{"*github*", "api.github.com", true}, {"github.com", "api.github.com", false}, {"10.*;192.168.*", "10.1.2.3", true},
		{"", "api.github.com", false}, {"*", "anything", true},
	} {
		if got := bypassed(tc.list, tc.host); got != tc.want {
			t.Errorf("bypassed(%q, %q) = %v", tc.list, tc.host, got)
		}
	}
}

// End to end through a proxy Windows names: the request goes to it, and a proxy asking for a
// sign-in (407) fails the check with no credentials ever sent.
func TestCheckThroughProxy(t *testing.T) {
	for _, status := range []int{200, 407} {
		var asked atomic.Int32
		var sawAuth atomic.Bool
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked.Add(1)
			if r.Header.Get("Proxy-Authorization") != "" {
				sawAuth.Store(true)
			}
			if r.URL.Host != "github.invalid" {
				t.Errorf("the proxy was asked for %q", r.URL)
			}
			if status == 407 {
				w.Header().Set("Proxy-Authenticate", `Negotiate`)
				w.Header().Add("Proxy-Authenticate", `NTLM`)
				w.WriteHeader(407)
				return
			}
			w.Write([]byte(`{"tag_name":"v1.1.0"}`))
		}))
		fake(t, 0, "")
		apiURL = "http://github.invalid/repos/GamehunterKaan/PulseMap/releases/latest" // only the proxy can answer
		systemSettings = func() (windowsProxy, error) { return windowsProxy{proxy: proxy.Listener.Addr().String()}, nil }
		dir := t.TempDir()
		SetChoice(dir, true)
		_, newer, err := check(t, dir, "1.0.0")
		if asked.Load() != 1 || sawAuth.Load() || (status == 200) != (newer && err == nil) {
			t.Errorf("status %d: newer %v, %v; proxy asked %d times, credentials sent %v", status, newer, err, asked.Load(), sawAuth.Load())
		}
		proxy.Close()
	}
}

var proxyShape = regexp.MustCompile(`^([0-9A-Za-z.-]{1,255}|\[[0-9A-Fa-f:.]+\]):[1-9][0-9]{0,4}$`)

// Whatever Windows or a PAC file answers, only a plain host:port is ever used, and nothing panics.
func FuzzProxyAnswers(f *testing.F) {
	for _, s := range []string{"a:8080;b:8080", "DIRECT", "http=web:80;https=sec:443", "<local>;*.x", "[::1]:3128", "u:p@h:1", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, r := range []struct {
			p  *url.URL
			ok bool
		}{pair(firstProxy(s)), pair(staticProxy(s, "https"))} {
			if r.ok && (r.p.Scheme != "http" || r.p.User != nil || r.p.Path != "" || !proxyShape.MatchString(r.p.Host)) {
				t.Fatalf("%q gave proxy %v", s, r.p)
			}
		}
		bypassed(s, "api.github.com")
	})
}

func pair(p *url.URL, ok bool) struct {
	p  *url.URL
	ok bool
} {
	return struct {
		p  *url.URL
		ok bool
	}{p, ok}
}
