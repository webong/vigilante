package main

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

// Build metadata injected via -ldflags in release builds.
var (
	buildVersion = "dev"
	buildCommit  = ""
	buildDate    = ""
)

func versionString() string {
	ver := buildVersion
	commit := buildCommit
	date := buildDate

	if info, ok := debug.ReadBuildInfo(); ok {
		if ver == "dev" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			ver = info.Main.Version
		}
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				if commit == "" {
					commit = s.Value
				}
			case "vcs.time":
				if date == "" {
					date = s.Value
				}
			}
		}
	}
	if len(commit) > 7 {
		commit = commit[:7]
	}

	var parts []string
	if commit != "" {
		parts = append(parts, commit)
	}
	if date != "" {
		parts = append(parts, date)
	}
	parts = append(parts, runtime.GOOS+"/"+runtime.GOARCH)
	return fmt.Sprintf("vigilante %s (%s)", ver, strings.Join(parts, ", "))
}
