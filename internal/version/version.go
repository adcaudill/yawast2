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
