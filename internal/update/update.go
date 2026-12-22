// Package update is the opt-in update check (D19, D162, D199): the user's choice and the last
// check in update.json, at most one request a day to GitHub Releases, and its answer. It is the
// app's only network call; it never downloads anything. The window's question and notice are
// internal/ui's.
package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// State is what update.json holds.
type State struct {
	Asked     bool      // the user has answered the first-launch question
	On        bool      // the user agreed to the check
	LastCheck time.Time // when the last request was started, whether it worked or not
	Latest    string    // the latest release's tag the last request saw, "" if none yet
	Dismissed string    // the version whose notice the user dismissed, "1.2.0", or ""
}

// Release is a newer release to tell the user about.
type Release struct {
	Version string // "1.2.0"
	URL     string // its page on GitHub, built here, never taken from the network
}

const (
	fileName     = "update.json"
	stateVersion = 1
	interval     = 24 * time.Hour
	bodyCap      = 1 << 20
	releasesPage = "https://github.com/GamehunterKaan/PulseMap/releases/tag/"
)

// Settable by this package's tests only.
var (
	apiURL = "https://api.github.com/repos/GamehunterKaan/PulseMap/releases/latest"
	now    = time.Now
)

// mu serialises every read-change-write of update.json within the process, so the check's stamp
// never undoes a choice the user just made.
var mu sync.Mutex

type stateFile struct {
	Version   int       `json:"version"`
	Asked     bool      `json:"asked"`
	On        bool      `json:"on"`
	LastCheck time.Time `json:"lastCheck"`
	Latest    string    `json:"latest"`
	Dismissed string    `json:"dismissed"`
}

// Load reads dir/update.json. A missing, damaged, unreadable or other-version file reads as never
// asked, off.
func Load(dir string) State {
	mu.Lock()
	defer mu.Unlock()
	s, _ := load(dir)
	return s
}

// load is Load with an error for a file that is there but can't be read: its caller must not
// write over it, since that would lose the user's choice (#93).
func load(dir string) (State, error) {
	var b []byte
	err := retry(func() (err error) { b, err = os.ReadFile(filepath.Join(dir, fileName)); return err })
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return State{}, err
	}
	var f stateFile
	if err != nil || json.Unmarshal(b, &f) != nil || f.Version != stateVersion {
		return State{}, nil
	}
	if _, ok := parseTag(f.Latest); !ok {
		f.Latest = ""
	}
	if _, ok := parseTag(f.Dismissed); !ok {
		f.Dismissed = ""
	}
	return State{Asked: f.Asked, On: f.On, LastCheck: f.LastCheck, Latest: f.Latest, Dismissed: f.Dismissed}, nil
}

// retry runs f until it works or finds no file, for up to 0.2 s: another PulseMap reading or
// replacing update.json makes both fail for a moment.
func retry(f func() error) error {
	err := f()
	for i := 0; i < 10 && err != nil && !errors.Is(err, fs.ErrNotExist); i++ {
		time.Sleep(20 * time.Millisecond)
		err = f()
	}
	return err
}

func save(dir string, s State) error {
	f := stateFile{stateVersion, s.Asked, s.On, s.LastCheck, s.Latest, s.Dismissed}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, fileName+".*.tmp")
	if err != nil {
		return err
	}
	_, err = tmp.Write(append(b, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = retry(func() error { return os.Rename(tmp.Name(), filepath.Join(dir, fileName)) })
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// SetChoice records the user's answer: the check on or off.
func SetChoice(dir string, on bool) error {
	mu.Lock()
	defer mu.Unlock()
	s, err := load(dir)
	if err != nil {
		return err
	}
	s.Asked, s.On = true, on
	return save(dir, s)
}

// Dismiss records that the user dismissed the notice for version (a Release's Version): Check
// doesn't offer it, or anything older, again (D210(3)).
func Dismiss(dir, version string) error {
	v, ok := parseTag(version)
	if !ok {
		return fmt.Errorf("update: can't dismiss %.40q: not a release version", version)
	}
	mu.Lock()
	defer mu.Unlock()
	s, err := load(dir)
	if err != nil {
		return err
	}
	s.Dismissed = v.String()
	return save(dir, s)
}

// Check says whether a release newer than version, and newer than a dismissed one, exists. Only with the check on, for a release
// version, and 24 hours after the last attempt (or with that attempt in the future, from a wrong
// clock) does it ask GitHub; the attempt is stamped first, so a failure, a hang or a second
// instance doesn't ask again that day. Otherwise it answers from the last answer seen. Off, or
// for a development build, the answer is always "none". A failure returns its error, for the log
// only: the user is never told (D19).
func Check(ctx context.Context, dir, version string) (Release, bool, error) {
	cur, ok := parseVersion(version)
	mu.Lock()
	s, err := load(dir)
	if err != nil || !s.On || !ok {
		mu.Unlock()
		return Release{}, false, err
	}
	t := now()
	if !s.LastCheck.IsZero() && !s.LastCheck.After(t) && t.Sub(s.LastCheck) < interval {
		mu.Unlock()
		rel, newer := answer(s.Latest, cur, s.Dismissed)
		return rel, newer, nil
	}
	s.LastCheck = t
	err = save(dir, s)
	mu.Unlock()
	if err != nil {
		return Release{}, false, fmt.Errorf("update: can't record the check, so not asking: %w", err)
	}
	tag, err := latestTag(ctx)
	mu.Lock()
	defer mu.Unlock()
	s, lerr := load(dir) // as it is now: the user may have changed their choice meanwhile
	if lerr != nil {
		return Release{}, false, errors.Join(err, lerr)
	}
	if err == nil {
		s.Latest = tag
		err = save(dir, s)
	}
	if !s.On {
		return Release{}, false, err
	}
	rel, newer := answer(s.Latest, cur, s.Dismissed)
	return rel, newer, err
}

func answer(tag string, cur version, dismissed string) (Release, bool) {
	v, ok := parseTag(tag)
	if !ok || !v.newerThan(cur) {
		return Release{}, false
	}
	if d, ok := parseTag(dismissed); ok && !v.newerThan(d) {
		return Release{}, false
	}
	return Release{Version: v.String(), URL: releasesPage + url.PathEscape(tag)}, true
}

// latestTag asks GitHub for the latest published release, which skips drafts and prereleases,
// and returns its tag_name, checked strictly. No release yet is a 404, an error like any other.
// Finding the proxy takes at most 5 s, the request at most 10 s more (D162, D165).
func latestTag(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", err
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = http.ProxyURL(findProxy(ctx, req.URL)) // nil: direct
	client := &http.Client{Timeout: 10 * time.Second, Transport: t, CheckRedirect: sameHost}
	req.Header.Set("User-Agent", "PulseMap") // GitHub needs one; nothing more is sent
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("update: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("update: GitHub answered %s", resp.Status)
	}
	var r struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, bodyCap)).Decode(&r); err != nil {
		return "", fmt.Errorf("update: reading GitHub's answer: %w", err)
	}
	if _, ok := parseTag(r.TagName); !ok {
		return "", fmt.Errorf("update: GitHub's latest tag %.40q isn't a version", r.TagName)
	}
	return r.TagName, nil
}

// sameHost refuses a redirect that leaves the API's host or https.
func sameHost(req *http.Request, via []*http.Request) error {
	api, _ := url.Parse(apiURL)
	if req.URL.Scheme != api.Scheme || req.URL.Host != api.Host || len(via) >= 5 {
		return errors.New("redirect refused")
	}
	return nil
}

type version struct {
	n   [3]int
	pre string // "" for a release
}

func (v version) String() string { return fmt.Sprintf("%d.%d.%d", v.n[0], v.n[1], v.n[2]) }

// newerThan: a release is newer than the same numbers' prerelease; prereleases aren't compared
// among themselves, since only releases are ever offered.
func (v version) newerThan(w version) bool {
	for i := range v.n {
		if v.n[i] != w.n[i] {
			return v.n[i] > w.n[i]
		}
	}
	return v.pre == "" && w.pre != ""
}

// parseTag accepts a release tag only: an optional "v" and three numbers, nothing else.
func parseTag(s string) (version, bool) {
	v, ok := parseVersion(s)
	return v, ok && v.pre == ""
}

// Checks says whether a build of this version ever checks: a release does, a development build
// doesn't.
func Checks(version string) bool { _, ok := parseVersion(version); return ok }

// parseVersion accepts what the release workflow stamps (D161): 1.0.0 or 1.0.0-rc.1, "v" allowed.
// A development build ("dev", 0.0.0-dev.<sha>) or anything else is refused: it never checks.
func parseVersion(s string) (version, bool) {
	const preChars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ."
	var v version
	s, pre, hasPre := strings.Cut(strings.TrimPrefix(s, "v"), "-")
	if hasPre && (pre == "" || strings.HasPrefix(pre, "dev") || strings.Trim(pre, preChars) != "") {
		return v, false
	}
	v.pre = pre
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return v, false
	}
	for i, p := range parts {
		if len(p) == 0 || len(p) > 9 || strings.Trim(p, "0123456789") != "" {
			return v, false
		}
		v.n[i], _ = strconv.Atoi(p)
	}
	return v, true
}
