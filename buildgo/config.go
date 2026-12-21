package main
import (
	"os"
	"time"
	"strings"
	"path"
)
var (
	DEBUG bool
	DRYRUN bool
	CMDS [][]string
	IMAGE string
	VERSION string
	ENV []string
	ENVKEEP []string
)

func FmtVersion(t time.Time) string { 
	return F("%d.%02d%02d.%02d%02d%02d", t.Year()%1000, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second())
}

func init() {
	//DEBUG = true
	//DRYRUN = true
	if v := os.Getenv("DEBUG"); v!="" { DEBUG = true }
	if v := os.Getenv("DRYRUN"); v!="" { DRYRUN = true }
	perr(F("INFO DEBUG <%t>", DEBUG))
	perr(F("INFO DRYRUN <%t>", DRYRUN))

	IMAGE = "ghcr.io/shoce/helmbot/dev"
	//jj	show	--color=never	-T=commit_id.short(6)
	VERSION = FmtVersion(time.Now().UTC())
	ENV = []string{}
	ENVKEEP = []string{ "USER", "HOME", "PATH", "GOROOT", "GOPATH" }
	
	if len(args)>0 {
		if len(args) > 1 {
			perr("ERROR too many arguments")
			exit(1)
		}
		arg := args[0]
		n := strings.Count(arg, "/")
		if n >= strings.Count(IMAGE, "/") {
			IMAGE = arg
		} else {
			// https://pkg.go.dev/path#Base
			for range n+1 { IMAGE = path.Dir(IMAGE) }
			IMAGE = path.Join(IMAGE, arg)
		}
	}

	CMDS = [][]string {
		[]string {
			"echo", F("IMAGE [%s]", IMAGE),
		},
		[]string {
			"echo", F("VERSION [%s]", VERSION),
		},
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
			IMAGE + ":" + VERSION,
		},
		[]string {
			"container",
			"image",
			"push",
			IMAGE + ":" + VERSION,
		},
	}
}

