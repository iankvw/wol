package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

var (
	// Version is injected at build time via -ldflags.
	Version = "dev"
	// Commit is injected at build time via -ldflags.
	Commit = "unknown"
	// BuildTime is injected at build time via -ldflags.
	BuildTime = "unknown"
)

// Resolve returns the effective version, commit, and build time, falling back
// to Go module VCS metadata when build flags were not injected.
func Resolve() (version, commit, buildTime string) {
	version, commit, buildTime = Version, Commit, BuildTime
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				if commit == "unknown" && s.Value != "" {
					commit = s.Value
				}
			case "vcs.time":
				if buildTime == "unknown" && s.Value != "" {
					buildTime = s.Value
				}
			}
		}
	}
	return version, commit, buildTime
}

// String returns a human-readable version summary.
func String() string {
	v, c, bt := Resolve()
	return fmt.Sprintf("%s (commit=%s, built=%s, go=%s, os/arch=%s/%s)",
		v, c, bt, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
