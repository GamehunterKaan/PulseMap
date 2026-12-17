package ui

// A stand-in until internal/update keeps the dismissed version in update.json: this launch only.
var dismissedVersion string

func dismissedUpdate(string) string { return dismissedVersion }

func dismissUpdate(_, version string) error { dismissedVersion = version; return nil }
