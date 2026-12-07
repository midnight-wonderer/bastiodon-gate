package logging

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/midnight-wonderer/bastiodon-gate/core"
	"gopkg.in/natefinch/lumberjack.v2"
)

// ParseLevel maps a string log level name to slog.Level (defaulting to LevelInfo).
func ParseLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// NewStderrLogger builds a structured logger writing strictly to os.Stderr.
// Used by the ProxyCommand shim so os.Stdout remains clean for SSH traffic.
func NewStderrLogger(level string) *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: ParseLevel(level),
	}))
}

// NewDaemonLogger builds a structured logger backed by a rotating lumberjack log file
// (and optionally mirrored to os.Stderr when running in foreground).
func NewDaemonLogger(cfg core.LogSettings, logFile string, mirrorStderr bool) (*slog.Logger, io.Closer, error) {
	if logFile == "" {
		return NewStderrLogger(cfg.Level), noopCloser{}, nil
	}
	if err := os.MkdirAll(filepath.Dir(logFile), 0o700); err != nil {
		return nil, nil, err
	}

	maxSize := cfg.MaxSizeMB
	if maxSize <= 0 {
		maxSize = core.DefaultLogMaxSizeMB
	}
	maxBackups := cfg.MaxBackups
	if maxBackups < 0 {
		maxBackups = core.DefaultLogMaxBackups
	}

	lj := &lumberjack.Logger{
		Filename:   logFile,
		MaxSize:    maxSize,
		MaxBackups: maxBackups,
	}

	var out io.Writer = lj
	if mirrorStderr {
		out = io.MultiWriter(os.Stderr, lj)
	}
	return slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{
		Level: ParseLevel(cfg.Level),
	})), lj, nil
}

type noopCloser struct{}

func (noopCloser) Close() error { return nil }
