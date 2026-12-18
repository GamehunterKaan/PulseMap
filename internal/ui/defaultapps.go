package ui

// registeredAppName is PulseMap's value under HKLM\SOFTWARE\RegisteredApplications, which the
// MSI writes (D219, track B); the Default apps page finds PulseMap's entry by it.
const registeredAppName = "PulseMap"

// makeDefaultTitle is the command and the Settings button (D219(3)).
const makeDefaultTitle = "Make PulseMap the default for captures"

// defaultAppsLinks are tried in order: Windows' Default apps page at PulseMap's entry, then the
// page itself where that link isn't supported. Only the user can set a default (D219(3)).
var defaultAppsLinks = []string{"ms-settings:defaultapps?registeredAppMachine=" + registeredAppName, "ms-settings:defaultapps"}

// makeDefault opens the Default apps page through the shell, saying so in the bar if it can't.
func (v *View) makeDefault() {
	var err error
	for _, u := range defaultAppsLinks {
		if err = v.hooks.shellOpen(u); err == nil {
			return
		}
	}
	v.notify("Couldn't open Windows' Default apps: "+err.Error(), roleWarning)
}
