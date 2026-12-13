// Command vnet runs and inspects the five-VM Veilid network (plan §4).
//
// Boot-time commands run from the systemd units in playground/units; the rest are for the
// person at the terminal.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
)

type command struct {
	name    string
	summary string
	run     func(args []string) error
	hidden  bool
}

var commands = []command{
	{"status", "this node's state, readiness and peers (--all: every VM's)", cmdStatus, false},
	{"names", "map node IDs to VM names, and recover the network key's XOR bytes", cmdNames, false},
	{"id", "print a VM's node ID, for veilid-cli: vnet id veilid-03", cmdID, false},
	{"watch", "one line per Veilid message on the wire, named (wraps tshark)", cmdWatch, false},
	{"pcap", "capture port-5150 traffic to a file for Wireshark, e.g. vnet pcap 60s", cmdPcap, false},
	{"logs", "this node's log (-f to follow)", cmdLogs, false},
	{"ready", "exit 0 once this node is ready with four peers and the fence holds", cmdReady, false},
	{"fence-check", "prove the isolation layers: nothing here reaches the Internet", cmdFenceCheck, false},
	{"config", "render veilid-server's config for this VM (veilid.service runs it)", cmdConfig, false},
	{"net", "load the egress policy, sim addresses and flow counters (vnet-net.service)", cmdNet, false},
	{"netkey", "make the session's network key on veilid-01 (vnet-netkey.service)", cmdNetKey, false},
	{"keyserve", "serve the network key on the playground network (vnet-keyserve.service)", cmdKeyServe, false},
	{"getkey", "fetch the network key from veilid-01 (vnet-getkey.service)", cmdGetKey, false},
	{"ceremony", "make veilid-01's keys and its unsigned bootstrap payload (vnet-ceremony.service)", cmdCeremony, false},
	{"version", "print vnet's version", cmdVersion, false},
}

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) < 2 || os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help" {
		usage()
		return
	}
	name := os.Args[1]
	for _, c := range commands {
		if c.name == name {
			if err := c.run(os.Args[2:]); err != nil {
				var ec exitCode
				if errors.As(err, &ec) {
					os.Exit(int(ec))
				}
				if !errors.Is(err, flag.ErrHelp) {
					fmt.Fprintf(os.Stderr, "vnet %s: %v\n", name, err)
				}
				os.Exit(1)
			}
			return
		}
	}
	fmt.Fprintf(os.Stderr, "vnet: no command %q\n\n", name)
	usage()
	os.Exit(2)
}

func usage() {
	fmt.Fprintln(os.Stderr, "vnet: the five-node Veilid network on this playground")
	fmt.Fprintln(os.Stderr, "\nusage: vnet <command> [flags]   (vnet <command> -h for its flags)")
	fmt.Fprintln(os.Stderr)
	var cs []command
	for _, c := range commands {
		if !c.hidden {
			cs = append(cs, c)
		}
	}
	w := 0
	for _, c := range cs {
		w = max(w, len(c.name))
	}
	for _, c := range cs {
		fmt.Fprintf(os.Stderr, "  %-*s  %s\n", w, c.name, c.summary)
	}
	fmt.Fprintln(os.Stderr, "\nveilid-cli opens Veilid's own UI; veilid-cli -e entries prints the routing table.")
}

// exitCode makes a command exit with a status and no message.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit %d", int(e)) }

func flags(name, usageLine string) *flag.FlagSet {
	fs := flag.NewFlagSet("vnet "+name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: vnet %s %s\n", name, usageLine)
		fs.PrintDefaults()
	}
	return fs
}

func cmdVersion(args []string) error {
	fmt.Println("vnet", version)
	return nil
}

func human(b uint64) string {
	const unit = 1000
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "kMGTPE"[exp])
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
