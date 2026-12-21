//go:build !windows

package client

import "errors"

func enableSystemProxy(addr string) error {
	return errors.New("client: system proxy is only supported on Windows")
}

func restoreSystemProxy() (bool, error) {
	return false, nil
}

func restoreStaleSystemProxy() (bool, error) {
	return false, nil
}

func reconcileSystemProxy(addr string) (bool, error) {
	return false, nil
}

func reconcileSystemEnvProxy(addr string) (bool, error) {
	return false, nil
}
