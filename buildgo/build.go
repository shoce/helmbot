package main
import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)
const (
	NL = "\n"
)
var (
	DEBUG bool
	F = fmt.Sprintf
	pout = fmt.Print
	exit = os.Exit
	args = os.Args[1:]
)
func perr(msg string) {
	if strings.HasPrefix(msg, "DEBUG") && ! DEBUG { return }
	fmt.Fprint(os.Stderr, msg+NL)
}
func init() {
	//DEBUG = true
	if v := os.Getenv("DEBUG"); v != "" { DEBUG = true }
	perr(F("INFO DEBUG <%t>", DEBUG))
}
func dursince(t0 time.Time) time.Duration { return time.Since(t0).Truncate(time.Second/10) }
func main() {
	var err error
	perr(F("DEBUG go version <%s>", runtime.Version()))
	perr(F("DEBUG args [%s]", strings.Join(args, "][")))
	curdir, err := os.Getwd()
	if err!=nil {
		perr(F("ERROR Getwd %v", err))
		exit(1)
	}
	perr(F("DEBUG cur dir [%s]", curdir))
	perr("")
	t0 := time.Now()
	cmdargs := CMDARGS()
	for _, cmd := range CMDS {
		ecmd := exec.Command(cmd[0], append(cmd[1:], cmdargs...)...)
		ecmd.Stdout = os.Stdout
		ecmd.Stderr = os.Stderr
		for _, e := range ENVKEEP {
			ecmd.Env = append(ecmd.Env, e+"="+os.Getenv(e))
		}
		ecmd.Env = append(ecmd.Env, ENV()...)
		perr(F("DEBUG <%v> env ([%s])", dursince(t0), strings.Join(ecmd.Env, "] [")))
		cmdargss := F("[%s] [%s]", ecmd.Path, strings.Join(ecmd.Args, "] ["))
		perr(F("INFO <%v> (%s)", dursince(t0), cmdargss))
		// https://pkg.go.dev/exec#Command
		err = ecmd.Start()
		if err!=nil {
			perr(F("ERROR <%v> (%s) %v", dursince(t0), cmdargss, err))
			exit(1)
		}
		err = ecmd.Wait()
		if err!=nil {
			perr(F("ERROR <%v> (%s) %v", dursince(t0), cmdargss, err))
			exit(1)
		}
		perr(F("INFO <%v> (%s) finished", dursince(t0), cmdargss))
		perr("")
	}
}

