//go:build !windows

package update

import "errors"

// Outside Windows there are no system proxy settings to read: the environment is all (D165).
func readWindowsProxy() (windowsProxy, error) { return windowsProxy{}, errors.ErrUnsupported }

func runPAC(pacURL, target string) (string, error) { return "", errors.ErrUnsupported }
