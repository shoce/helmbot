package main
import (
	"time"
)
func FmtVersion(t time.Time) string { 
	return F("%d.%02d%02d.%02d%02d%02d", t.Year()%1000, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second())
}
var (
CMDS = [][]string {
	[]string {
		"container",
		"build",
		"-c", "4",
		"-m", "2g",
		//"--pull",
		//"--no-cache",
		"--platform", "linux/arm64,linux/amd64",
		"--progress", "plain",
		"-t",
	},
	[]string {
		"container",
		"image",
		"push",
	},
}
IMAGE = "ghcr.io/shoce/helmbot/dev"
VERSION = FmtVersion(time.Now().UTC())
CMDARGS = func() []string {
	return []string {
		IMAGE + ":" + VERSION,
	}
}
ENVKEEP = []string {"USER", "HOME", "PATH", "GOROOT", "GOPATH"}
ENV = func() []string {
	return []string {
	}
}
)

