package main
import (
	"time"
)
func FmtVersion(t time.Time) string { 
	return F("%d.%02d%02d.%02d%02d%02d", t.Year()%1000, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second())
}
var (
NAME = "ghcr.io/shoce/helmbot"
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
CMDARGS = func() []string {
	return []string {
		NAME + "/dev:" + FmtVersion(time.Now().UTC()),
	}
}
ENVKEEP = []string {"USER", "HOME", "PATH", "GOROOT", "GOPATH"}
ENV = func() []string {
	return []string {
	}
}
)

