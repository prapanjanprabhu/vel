// Package buildinfo exposes the version injected at link time:
//
//	go build -ldflags "-X github.com/vel-app/vel/pkg/buildinfo.Version=1.2.3"
package buildinfo

// Version is set via -ldflags; "dev" for local builds.
var Version = "dev"
