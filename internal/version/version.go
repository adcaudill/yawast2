// Package version reports the build version.
package version

import "runtime/debug"

// Version is set at build time via -ldflags "-X .../internal/version.Version=v1.2.3".
var Version = ""

// String returns the build version, falling back to module build info.
func String() string {
	if Version != "" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

// The User-Agent follows the pattern YAWAST has used since its first
// releases: a current desktop Chrome string, so sites serve what browsers
// get, with yawast's name and version in it, and the original YAWAST token
// ("like YAWAST/0.11.0/PY", as yawast-ng sent) so filters and allowlists
// written for earlier versions still match.
const (
	uaLineage = "(like YAWAST/0.11.0/PY)"
	// chromeVersion is the Chrome major version in the User-Agent. The
	// weekly update-data workflow keeps it current
	// (scripts/update-chrome-ua.sh).
	chromeVersion = "160"
)

// short is the version without a leading "v".
func short() string {
	v := String()
	if len(v) > 1 && v[0] == 'v' && v[1] >= '0' && v[1] <= '9' {
		return v[1:]
	}
	return v
}

// UserAgent is the default User-Agent for requests to the target:
//
//	Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko)
//	yawast/0.16.0 (like YAWAST/0.11.0/PY) Chrome/158.0.0.0 Safari/537.36
func UserAgent() string {
	return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) " +
		ServiceUserAgent() + " Chrome/" + chromeVersion + ".0.0.0 Safari/537.36"
}

// ServiceUserAgent is the User-Agent for requests to services other than
// the target, such as downloading data files: yawast/0.16.0 (like
// YAWAST/0.11.0/PY).
func ServiceUserAgent() string { return "yawast/" + short() + " " + uaLineage }
