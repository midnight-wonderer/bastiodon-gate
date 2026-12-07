package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/midnight-wonderer/bastiodon-gate/core"
)

// Run executes `bastiodon-gate connect`.
func (c *ConnectCmd) Run(app *App) error {
	target, err := core.ParseTargetArgs(c.Target)
	if err != nil {
		return err
	}
	settings, lockPath, err := app.loadSettings()
	if err != nil {
		return err
	}
	if _, err := app.CredentialsStore.Load(); err != nil {
		return app.ensureCredsHint(err)
	}

	ctx, stop := signalContext()
	defer stop()

	shim := app.newShim(settings, lockPath, !c.NoAutostart)
	return shim.Connect(ctx, target, app.Stdin, app.Stdout)
}

// Run executes `bastiodon-gate daemon`.
func (c *DaemonCmd) Run(app *App) error {
	settings, _, err := app.loadSettings()
	if err != nil {
		return err
	}
	c.applyOverrides(&settings)
	if err := settings.Validate(); err != nil {
		return err
	}

	creds, err := app.CredentialsStore.Load()
	if err != nil {
		return app.ensureCredsHint(err)
	}

	d, logCloser, err := app.newDaemon(settings, creds, !c.Background)
	if err != nil {
		return err
	}
	defer func() { _ = logCloser.Close() }()

	ctx, stop := signalContext()
	defer stop()

	return d.Run(ctx)
}

func (c *DaemonCmd) applyOverrides(s *core.Settings) {
	if c.ConnectPort != nil {
		s.Tunnel.ConnectPort = *c.ConnectPort
	}
	if c.IdleTimeout != nil {
		s.Daemon.IdleTimeout = core.Duration(*c.IdleTimeout)
	}
	if c.SNI != nil {
		s.Tunnel.SNI = *c.SNI
	}
	if c.MTU != nil {
		s.Tunnel.MTU = *c.MTU
	}
	if c.EndpointIPv6 != nil {
		s.Tunnel.EndpointIPv6 = *c.EndpointIPv6
	}
	if c.Insecure != nil {
		s.Tunnel.Insecure = *c.Insecure
	}
	if c.AlwaysReconnect != nil {
		s.Tunnel.AlwaysReconnect = *c.AlwaysReconnect
	}
}

// Run executes `bastiodon-gate status`.
func (c *StatusCmd) Run(app *App) error {
	settings, lockPath, err := app.loadSettings()
	if err != nil {
		return err
	}
	shim := app.newShim(settings, lockPath, false)
	st, err := shim.Status(context.Background())
	if err != nil {
		return fmt.Errorf("daemon not reachable (%s): %w", settings.Daemon.SocketPath, err)
	}

	if c.JSON {
		enc := json.NewEncoder(app.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}

	_, _ = fmt.Fprintf(app.Stdout, "Connected:      %v\n", st.Connected)
	_, _ = fmt.Fprintf(app.Stdout, "Socket:         %s\n", settings.Daemon.SocketPath)
	_, _ = fmt.Fprintf(app.Stdout, "Endpoint:       %s\n", st.Endpoint)
	_, _ = fmt.Fprintf(app.Stdout, "Tunnel IPv4:    %s\n", st.IPv4)
	_, _ = fmt.Fprintf(app.Stdout, "Tunnel IPv6:    %s\n", st.IPv6)
	_, _ = fmt.Fprintf(app.Stdout, "Active streams: %d\n", st.ActiveStreams)
	_, _ = fmt.Fprintf(app.Stdout, "Uptime:         %s\n", st.Uptime.Round(time.Second))
	if st.LastError != "" {
		_, _ = fmt.Fprintf(app.Stdout, "Last error:     %s\n", st.LastError)
	}
	return nil
}

// Run executes `bastiodon-gate stop`.
func (c *StopCmd) Run(app *App) error {
	settings, lockPath, err := app.loadSettings()
	if err != nil {
		return err
	}
	shim := app.newShim(settings, lockPath, false)
	if err := shim.Stop(context.Background()); err != nil {
		return fmt.Errorf("stop daemon (%s): %w", settings.Daemon.SocketPath, err)
	}
	_, _ = fmt.Fprintln(app.Stdout, "Daemon stopped.")
	return nil
}

// Run executes `bastiodon-gate register`.
func (c *RegisterCmd) Run(app *App) error {
	if !c.Force {
		if _, err := app.CredentialsStore.Load(); err == nil {
			ok, promptErr := app.promptYesNo(fmt.Sprintf("Credentials already exist at %s. Overwrite? (y/n): ", app.CredentialsStore.Path()))
			if promptErr != nil {
				return promptErr
			}
			if !ok {
				return errors.New("registration aborted")
			}
		}
	}

	acceptTOS := c.AcceptTOS
	if !acceptTOS {
		ok, err := app.promptYesNo("Accept Cloudflare Terms of Service (https://www.cloudflare.com/application/terms/)? (y/n): ")
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("terms of service not accepted")
		}
		acceptTOS = true
	}

	creds, err := app.Registrar.Register(context.Background(), core.RegisterOptions{
		Model:      c.Model,
		Locale:     c.Locale,
		DeviceName: c.Name,
		JWT:        c.JWT,
		AcceptTOS:  acceptTOS,
	})
	if err != nil {
		return err
	}

	if err := app.CredentialsStore.Save(creds); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(app.Stdout, "Registered and enrolled MASQUE device (%s).\nCredentials saved to %s\n", creds.ID, app.CredentialsStore.Path())
	return nil
}

// Run executes `bastiodon-gate enroll`.
func (c *EnrollCmd) Run(app *App) error {
	creds, err := app.CredentialsStore.Load()
	if err != nil {
		return app.ensureCredsHint(err)
	}

	regen := c.RegenKey
	for {
		updated, err := app.Registrar.Enroll(context.Background(), creds, core.EnrollOptions{
			DeviceName:    c.Name,
			RegenerateKey: regen,
		})
		if err == nil {
			if err := app.CredentialsStore.Save(updated); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(app.Stdout, "Enrolled device (%s). Credentials updated at %s\n", updated.ID, app.CredentialsStore.Path())
			return nil
		}

		if errors.Is(err, core.ErrInvalidPublicKey) && !regen {
			ok, promptErr := app.promptYesNo("Server rejected public key. Regenerate keypair and retry? (y/n): ")
			if promptErr != nil {
				return promptErr
			}
			if ok {
				regen = true
				continue
			}
		}
		return err
	}
}

// Run executes `bastiodon-gate ssh-config`.
func (c *SSHConfigCmd) Run(app *App) error {
	bin := executableForSnippet()
	var args []string
	if app.Profile != "" {
		args = append(args, "--profile", app.Profile)
	}
	if app.CustomConfig {
		args = append(args, "--config", app.Paths.Settings)
	}
	if app.CustomCreds {
		args = append(args, "--credentials", app.Paths.Credentials)
	}
	extra := ""
	if len(args) > 0 {
		extra = " " + strings.Join(args, " ")
	}
	_, _ = fmt.Fprintf(app.Stdout, `Host %s
    ProxyCommand %s connect%s %%h %%p
`, c.Host, bin, extra)
	return nil
}

// Run executes `bastiodon-gate version`.
func (c *VersionCmd) Run(app *App) error {
	_, _ = fmt.Fprintf(app.Stdout, "bastiodon-gate %s (%s)\n", app.Build.Version, app.Build.Commit)
	return nil
}
