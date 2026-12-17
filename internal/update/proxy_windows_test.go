package update

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"unsafe"
)

// The structs passed to WinHTTP match its 64-bit layout (both shipped architectures, D165).
func TestWinHTTPStructSizes(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("PulseMap ships 64-bit builds only")
	}
	for name, got := range map[string]uintptr{
		"WINHTTP_CURRENT_USER_IE_PROXY_CONFIG": unsafe.Sizeof(ieProxyConfig{}),
		"WINHTTP_AUTOPROXY_OPTIONS":            unsafe.Sizeof(autoProxyOptions{}),
		"WINHTTP_PROXY_INFO":                   unsafe.Sizeof(proxyInfo{}),
	} {
		want := map[string]uintptr{"WINHTTP_CURRENT_USER_IE_PROXY_CONFIG": 32, "WINHTTP_AUTOPROXY_OPTIONS": 32, "WINHTTP_PROXY_INFO": 24}[name]
		if got != want {
			t.Errorf("%s is %d bytes, want %d", name, got, want)
		}
	}
}

// The real settings call works here; what it says is the machine's.
func TestReadWindowsProxy(t *testing.T) {
	if _, err := readWindowsProxy(); err != nil {
		t.Fatal(err)
	}
}

// WinHTTP runs a PAC file served on the loopback address, and DIRECT reads as no proxy. WinHTTP
// reuses a PAC file it fetched for the same URL despite the no-cache flags (spike, D165), so the
// second call asks for another URL.
func TestPACOverLoopback(t *testing.T) {
	var answer atomic.Value
	answer.Store("PROXY 127.0.0.1:3128; PROXY 127.0.0.1:3129")
	var fetched atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched.Add(1)
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Write([]byte(`function FindProxyForURL(url, host) { return "` + answer.Load().(string) + `"; }`))
	}))
	defer srv.Close()
	target := "https://api.github.com/repos/GamehunterKaan/PulseMap/releases/latest"
	got, err := runPAC(srv.URL+"/proxy.pac", target)
	if p, ok := firstProxy(got); err != nil || !ok || p.Host != "127.0.0.1:3128" || fetched.Load() == 0 {
		t.Fatalf("PAC answer %q, %v, fetched %d times", got, err, fetched.Load())
	}
	answer.Store("DIRECT")
	if got, err := runPAC(srv.URL+"/direct.pac", target); err != nil || !isDirect(got) || fetched.Load() < 2 {
		t.Errorf("changed PAC: %q, %v (fetched %d times)", got, err, fetched.Load())
	}
}
