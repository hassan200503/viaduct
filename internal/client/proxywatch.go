package client

import (
	"context"
	"time"
)

// proxyWatchInterval is a variable so tests can shorten it.
var proxyWatchInterval = 5 * time.Second

// watchProxyState keeps the per-user Windows proxy settings pointed at this
// client for as long as it runs. If the user or another program turns the
// proxy off, browsers would silently bypass the tunnel even after the phone
// node comes back. Re-applying the same settings is safe: the original user
// settings are still saved under the backup keys and are restored on stop.
func (c *Client) watchProxyState(ctx context.Context) {
	ticker := time.NewTicker(proxyWatchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if c.cfg.SystemProxy && c.systemProxyActive.Load() {
			changed, err := reconcileSystemProxy(c.cfg.HTTPProxyListen)
			if err != nil {
				c.log.Debug("system proxy check failed", "err", err)
			} else if changed {
				c.events.Add("warn", "Windows system proxy was changed; restored to %s", c.cfg.HTTPProxyListen)
				c.log.Warn("system proxy was changed externally; restored", "proxy", c.cfg.HTTPProxyListen)
			}
		}
		if c.cfg.SystemEnvProxy && c.systemEnvProxyActive.Load() {
			changed, err := reconcileSystemEnvProxy(c.cfg.HTTPProxyListen)
			if err != nil {
				c.log.Debug("environment proxy check failed", "err", err)
			} else if changed {
				c.events.Add("warn", "User proxy variables were changed; restored to %s", c.cfg.HTTPProxyListen)
				c.log.Warn("environment proxy was changed externally; restored", "proxy", c.cfg.HTTPProxyListen)
			}
		}
	}
}
