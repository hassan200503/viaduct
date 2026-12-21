//go:build windows

package client

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// The user environment lives in HKCU\Environment. Tools started AFTER the
// change (new shells, package managers, IDEs) inherit it; already-running
// processes do not re-read their environment, which is why the Windows
// Internet Settings proxy remains the primary browser path.
const envProxyBackupKey = `Software\Viaduct\EnvProxyBackup`

var envProxyNames = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}

// notifyEnvChange is a variable so tests can assert the broadcast without a
// desktop session.
var notifyEnvChange = broadcastEnvChange

type envProxySettings struct {
	values map[string]stringSetting
}

func enableSystemEnvProxy(addr string) error {
	if err := enableSystemEnvProxyWith(activeSysProxyStore, addr); err != nil {
		return err
	}
	applyEnvToProcess(addr)
	return nil
}

func restoreSystemEnvProxy() (bool, error) {
	restored, saved, err := restoreSystemEnvProxyWith(activeSysProxyStore)
	if restored {
		restoreEnvInProcess(saved)
	}
	return restored, err
}

// envProxyMatches reports whether the user environment already carries all
// four values this client publishes.
func envProxyMatches(store sysProxyStore, addr string) (bool, error) {
	values := proxyEnvValues(addr)
	for _, name := range envProxyNames {
		v, present, err := store.readString(`Environment`, name)
		if err != nil {
			return false, err
		}
		if !present || v != values[name] {
			return false, nil
		}
	}
	return true, nil
}

// reconcileSystemEnvProxy re-applies the user proxy variables if they were
// removed or changed while the client is running. It returns true only when
// it had to restore them.
func reconcileSystemEnvProxy(addr string) (bool, error) {
	changed, err := reconcileSystemEnvProxyWith(activeSysProxyStore, addr)
	if changed {
		applyEnvToProcess(addr)
	}
	return changed, err
}

func reconcileSystemEnvProxyWith(store sysProxyStore, addr string) (bool, error) {
	ok, err := envProxyMatches(store, addr)
	if err != nil || ok {
		return false, err
	}
	pending, present, err := store.readDWORD(envProxyBackupKey, "Pending")
	if err != nil {
		return false, err
	}
	if !present || pending != 1 {
		return false, errors.New("client: environment proxy backup is not active")
	}
	if err := enableSystemEnvProxyWith(store, addr); err != nil {
		return false, err
	}
	return true, nil
}

func restoreStaleSystemEnvProxy() (bool, error) {
	pending, present, err := activeSysProxyStore.readDWORD(envProxyBackupKey, "Pending")
	if err != nil || !present || pending != 1 {
		return false, err
	}
	pid, have, err := activeSysProxyStore.readDWORD(envProxyBackupKey, "OwnerPID")
	if err != nil {
		return false, err
	}
	if have && winProcessAlive(pid) {
		return false, nil
	}
	restored, saved, err := restoreSystemEnvProxyWith(activeSysProxyStore)
	if restored {
		restoreEnvInProcess(saved)
	}
	return restored, err
}

func enableSystemEnvProxyWith(store sysProxyStore, addr string) error {
	if strings.TrimSpace(addr) == "" {
		return errors.New("client: empty HTTP proxy address for system environment proxy")
	}
	pending, present, err := store.readDWORD(envProxyBackupKey, "Pending")
	if err != nil {
		return err
	}
	if !present || pending != 1 {
		current := readCurrentEnvProxy(store)
		if err := saveEnvProxyBackup(store, current); err != nil {
			return err
		}
	}
	if err := store.writeDWORD(envProxyBackupKey, "OwnerPID", uint32(os.Getpid())); err != nil {
		return err
	}
	values := proxyEnvValues(addr)
	for _, name := range envProxyNames {
		if err := store.writeString(envProxyBackupKey, "Active"+name, values[name]); err != nil {
			return err
		}
		if err := store.writeString(`Environment`, name, values[name]); err != nil {
			return err
		}
	}
	return notifyEnvChange()
}

// restoreSystemEnvProxyWith restores the saved user environment and returns
// the settings that were in effect while the proxy was enabled (so the
// current process can be reverted too).
func restoreSystemEnvProxyWith(store sysProxyStore) (bool, envProxySettings, error) {
	saved, pending, err := loadEnvProxyBackup(store)
	if err != nil || !pending {
		return false, envProxySettings{}, err
	}
	active := envProxySettings{values: make(map[string]stringSetting, len(envProxyNames))}
	for _, name := range envProxyNames {
		v, present, err := store.readString(envProxyBackupKey, "Active"+name)
		if err == nil && present {
			active.values[name] = stringSetting{present: true, value: v}
		}
		if s, ok := saved.values[name]; ok && s.present {
			if err := store.writeString(`Environment`, name, s.value); err != nil {
				return false, active, err
			}
		} else if err := store.deleteValue(`Environment`, name); err != nil {
			return false, active, err
		}
	}
	if err := store.writeDWORD(envProxyBackupKey, "Pending", 0); err != nil {
		return true, active, err
	}
	if err := notifyEnvChange(); err != nil {
		return true, active, err
	}
	return true, active, nil
}

func readCurrentEnvProxy(store sysProxyStore) envProxySettings {
	st := envProxySettings{values: make(map[string]stringSetting, len(envProxyNames))}
	for _, name := range envProxyNames {
		v, present, err := store.readString(`Environment`, name)
		if err == nil {
			st.values[name] = stringSetting{present: present, value: v}
		}
	}
	return st
}

func saveEnvProxyBackup(store sysProxyStore, st envProxySettings) error {
	for _, name := range envProxyNames {
		setting, present := st.values[name]
		if err := store.writeDWORD(envProxyBackupKey, "Have"+name, boolDWORD(present && setting.present)); err != nil {
			return err
		}
		if present && setting.present {
			if err := store.writeString(envProxyBackupKey, name, setting.value); err != nil {
				return err
			}
		}
	}
	return store.writeDWORD(envProxyBackupKey, "Pending", 1)
}

func loadEnvProxyBackup(store sysProxyStore) (envProxySettings, bool, error) {
	st := envProxySettings{values: make(map[string]stringSetting, len(envProxyNames))}
	pending, present, err := store.readDWORD(envProxyBackupKey, "Pending")
	if err != nil || !present || pending != 1 {
		return st, false, err
	}
	for _, name := range envProxyNames {
		have, _, err := store.readDWORD(envProxyBackupKey, "Have"+name)
		if err != nil {
			return st, false, err
		}
		if have != 1 {
			st.values[name] = stringSetting{}
			continue
		}
		v, present, err := store.readString(envProxyBackupKey, name)
		if err != nil {
			return st, false, err
		}
		if !present {
			return st, false, fmt.Errorf("client: environment proxy backup is missing %s", name)
		}
		st.values[name] = stringSetting{present: true, value: v}
	}
	return st, true, nil
}

func proxyEnvValues(addr string) map[string]string {
	proxy := "http://" + addr
	return map[string]string{
		"HTTP_PROXY":  proxy,
		"HTTPS_PROXY": proxy,
		"ALL_PROXY":   proxy,
		"NO_PROXY":    "localhost,127.0.0.1,::1",
	}
}

func applyEnvToProcess(addr string) {
	for name, value := range proxyEnvValues(addr) {
		_ = os.Setenv(name, value)
	}
}

func restoreEnvInProcess(active envProxySettings) {
	for name, setting := range active.values {
		if setting.present {
			_ = os.Setenv(name, setting.value)
		} else {
			_ = os.Unsetenv(name)
		}
	}
}

var procSendMessageTimeoutW = syscall.NewLazyDLL("user32.dll").NewProc("SendMessageTimeoutW")

func broadcastEnvChange() error {
	const (
		hwndBroadcast   = 0xffff
		wmSettingChange = 0x001a
		smtoAbortIfHung = 0x0002
	)
	param, err := syscall.UTF16PtrFromString("Environment")
	if err != nil {
		return err
	}
	r1, _, e1 := procSendMessageTimeoutW.Call(
		hwndBroadcast, wmSettingChange, 0,
		uintptr(unsafe.Pointer(param)), smtoAbortIfHung, 5000, 0,
	)
	if r1 != 0 {
		return nil
	}
	// A broadcast legitimately reports zero when every receiver timed out or
	// no window listens. The registry write already happened, so this is at
	// most advisory; still surface a real API error.
	if e1 != nil && e1 != syscall.Errno(0) {
		return e1
	}
	return nil
}
