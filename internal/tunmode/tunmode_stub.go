//go:build !windows

// Package tunmode runs the optional Windows TUN front end.
package tunmode

import (
	"context"
	"errors"
	"log/slog"

	"github.com/hassan200503/viaduct/internal/config"
)

// Run is only implemented on Windows.
func Run(ctx context.Context, cfg *config.TunConfig, logger *slog.Logger) error {
	return errors.New("tun: only supported on Windows")
}
