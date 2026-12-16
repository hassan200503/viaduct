//go:build !windows

package client

import "errors"

func enableSystemEnvProxy(addr string) error {
	return errors.New("client: system environment proxy is only supported on Windows")
}

func restoreSystemEnvProxy() (bool, error) {
	return false, nil
}

func restoreStaleSystemEnvProxy() (bool, error) {
	return false, nil
}
