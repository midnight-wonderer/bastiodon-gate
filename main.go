package main

import (
	"fmt"
	"os"

	"github.com/alecthomas/kong"
	"github.com/midnight-wonderer/bastiodon-gate/cmd"
)

var (
	version = "dev"
	commit  = "none"
)

func main() {
	var cli cmd.CLI
	parser, err := kong.New(&cli,
		kong.Name("bastiodon-gate"),
		kong.Description("SSH ProxyCommand gate multiplexing connections over a Cloudflare WARP / Zero Trust MASQUE tunnel."),
		kong.UsageOnError(),
	)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	kctx, err := parser.Parse(os.Args[1:])
	parser.FatalIfErrorf(err)

	app, err := cmd.NewApp(&cli, cmd.BuildInfo{
		Version: version,
		Commit:  commit,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "bastiodon-gate: %v\n", err)
		os.Exit(1)
	}
	if err := kctx.Run(app); err != nil {
		fmt.Fprintf(os.Stderr, "bastiodon-gate: %v\n", err)
		os.Exit(1)
	}
}
