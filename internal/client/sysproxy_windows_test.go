//go:build windows

package client

import (
	"os"
	"testing"
)

type fakeSysProxyStore struct {
	dwords   map[string]uint32
	strings  map[string]string
	notifies int
}

func newFakeSysProxyStore() *fakeSysProxyStore {
	return &fakeSysProxyStore{
		dwords:  make(map[string]uint32),
		strings: make(map[string]string),
	}
}

func (f *fakeSysProxyStore) key(key, name string) string {
	return key + "\\" + name
}

func (f *fakeSysProxyStore) readDWORD(key, name string) (uint32, bool, error) {
	v, ok := f.dwords[f.key(key, name)]
	return v, ok, nil
}

func (f *fakeSysProxyStore) readString(key, name string) (string, bool, error) {
	v, ok := f.strings[f.key(key, name)]
	return v, ok, nil
}

func (f *fakeSysProxyStore) writeDWORD(key, name string, value uint32) error {
	k := f.key(key, name)
	delete(f.strings, k)
	f.dwords[k] = value
	return nil
}

func (f *fakeSysProxyStore) writeString(key, name, value string) error {
	k := f.key(key, name)
	delete(f.dwords, k)
	f.strings[k] = value
	return nil
}

func (f *fakeSysProxyStore) deleteValue(key, name string) error {
	k := f.key(key, name)
	delete(f.dwords, k)
	delete(f.strings, k)
	return nil
}

func (f *fakeSysProxyStore) notify() error {
	f.notifies++
	return nil
}

func useFakeSysProxyStore(t *testing.T, fake *fakeSysProxyStore) {
	t.Helper()
	old := activeSysProxyStore
	activeSysProxyStore = fake
	t.Cleanup(func() { activeSysProxyStore = old })
}

func requireStringValue(t *testing.T, fake *fakeSysProxyStore, key, name, want string) {
	t.Helper()
	got, present, err := fake.readString(key, name)
	if err != nil || !present || got != want {
		t.Fatalf("%s\\%s = %q present=%v err=%v, want %q", key, name, got, present, err, want)
	}
}

func requireDWORDValue(t *testing.T, fake *fakeSysProxyStore, key, name string, want uint32) {
	t.Helper()
	got, present, err := fake.readDWORD(key, name)
	if err != nil || !present || got != want {
		t.Fatalf("%s\\%s = %d present=%v err=%v, want %d", key, name, got, present, err, want)
	}
}

func TestEnableSystemProxyBacksUpAndRestores(t *testing.T) {
	fake := newFakeSysProxyStore()
	useFakeSysProxyStore(t, fake)
	fake.writeDWORD(internetSettingsKey, "ProxyEnable", 0)
	fake.writeString(internetSettingsKey, "ProxyServer", "old:8080")
	fake.writeString(internetSettingsKey, "ProxyOverride", "old-bypass")
	fake.writeString(internetSettingsKey, "AutoConfigURL", "http://pac.test/proxy.pac")

	if restored, err := restoreStaleSystemProxy(); err != nil || restored {
		t.Fatalf("no backup restoreStale = %v %v", restored, err)
	}
	if err := enableSystemProxy("127.0.0.1:11091"); err != nil {
		t.Fatal(err)
	}
	requireDWORDValue(t, fake, proxyBackupKey, "Pending", 1)
	requireDWORDValue(t, fake, proxyBackupKey, "HaveProxyEnable", 1)
	requireDWORDValue(t, fake, proxyBackupKey, "HaveProxyServer", 1)
	requireDWORDValue(t, fake, proxyBackupKey, "HaveProxyOverride", 1)
	requireDWORDValue(t, fake, proxyBackupKey, "HaveAutoConfigURL", 1)
	requireDWORDValue(t, fake, proxyBackupKey, "ProxyEnable", 0)
	requireDWORDValue(t, fake, proxyBackupKey, "OwnerPID", uint32(os.Getpid()))
	requireStringValue(t, fake, proxyBackupKey, "ProxyServer", "old:8080")
	requireStringValue(t, fake, proxyBackupKey, "ProxyOverride", "old-bypass")
	requireStringValue(t, fake, proxyBackupKey, "AutoConfigURL", "http://pac.test/proxy.pac")
	requireDWORDValue(t, fake, internetSettingsKey, "ProxyEnable", 1)
	requireStringValue(t, fake, internetSettingsKey, "ProxyServer", "127.0.0.1:11091")
	requireStringValue(t, fake, internetSettingsKey, "ProxyOverride", proxyOverrideValue)
	if _, present, _ := fake.readString(internetSettingsKey, "AutoConfigURL"); present {
		t.Fatal("AutoConfigURL was not cleared while system proxy is active")
	}
	if fake.notifies != 1 {
		t.Fatalf("notifies = %d, want 1", fake.notifies)
	}

	if err := enableSystemProxy("127.0.0.1:11092"); err != nil {
		t.Fatal(err)
	}
	requireStringValue(t, fake, proxyBackupKey, "ProxyServer", "old:8080")
	requireStringValue(t, fake, internetSettingsKey, "ProxyServer", "127.0.0.1:11092")
	requireDWORDValue(t, fake, proxyBackupKey, "Pending", 1)

	if restored, err := restoreStaleSystemProxy(); err != nil || restored {
		t.Fatalf("live owner restoreStale = %v %v, want false nil", restored, err)
	}
	requireStringValue(t, fake, internetSettingsKey, "ProxyServer", "127.0.0.1:11092")

	if restored, err := restoreSystemProxy(); err != nil || !restored {
		t.Fatalf("restoreSystemProxy = %v %v, want true nil", restored, err)
	}
	requireDWORDValue(t, fake, internetSettingsKey, "ProxyEnable", 0)
	requireStringValue(t, fake, internetSettingsKey, "ProxyServer", "old:8080")
	requireStringValue(t, fake, internetSettingsKey, "ProxyOverride", "old-bypass")
	requireStringValue(t, fake, internetSettingsKey, "AutoConfigURL", "http://pac.test/proxy.pac")
	requireDWORDValue(t, fake, proxyBackupKey, "Pending", 0)
	if fake.notifies != 3 {
		t.Fatalf("notifies = %d, want 3", fake.notifies)
	}
	if restored, err := restoreSystemProxy(); err != nil || restored {
		t.Fatalf("second restoreSystemProxy = %v %v, want false nil", restored, err)
	}
	if fake.notifies != 3 {
		t.Fatalf("second restore notified unexpectedly: %d", fake.notifies)
	}
}

func TestReconcileSystemProxyRestoresExternalChange(t *testing.T) {
	fake := newFakeSysProxyStore()
	useFakeSysProxyStore(t, fake)
	fake.writeDWORD(internetSettingsKey, "ProxyEnable", 0)
	if err := enableSystemProxy("127.0.0.1:11091"); err != nil {
		t.Fatal(err)
	}
	notifies := fake.notifies

	changed, err := reconcileSystemProxy("127.0.0.1:11091")
	if err != nil || changed {
		t.Fatalf("reconcile with correct settings = %v %v, want false nil", changed, err)
	}
	if fake.notifies != notifies {
		t.Fatal("reconcile notified when nothing changed")
	}

	// Simulate the user or another program turning the system proxy off.
	fake.writeDWORD(internetSettingsKey, "ProxyEnable", 0)
	changed, err = reconcileSystemProxy("127.0.0.1:11091")
	if err != nil || !changed {
		t.Fatalf("reconcile after external disable = %v %v, want true nil", changed, err)
	}
	requireDWORDValue(t, fake, internetSettingsKey, "ProxyEnable", 1)
	requireStringValue(t, fake, internetSettingsKey, "ProxyServer", "127.0.0.1:11091")
	// The original user settings must still be preserved for clean restore.
	requireDWORDValue(t, fake, proxyBackupKey, "Pending", 1)
	requireDWORDValue(t, fake, proxyBackupKey, "ProxyEnable", 0)
	if restored, err := restoreSystemProxy(); err != nil || !restored {
		t.Fatalf("restore = %v %v, want true nil", restored, err)
	}
	requireDWORDValue(t, fake, internetSettingsKey, "ProxyEnable", 0)
}

func TestEnableSystemProxyNoPreviousSettings(t *testing.T) {
	fake := newFakeSysProxyStore()
	useFakeSysProxyStore(t, fake)
	if err := enableSystemProxy("127.0.0.1:11091"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"HaveProxyEnable", "HaveProxyServer", "HaveProxyOverride", "HaveAutoConfigURL"} {
		requireDWORDValue(t, fake, proxyBackupKey, name, 0)
	}
	if restored, err := restoreSystemProxy(); err != nil || !restored {
		t.Fatalf("restoreSystemProxy = %v %v", restored, err)
	}
	for _, name := range []string{"ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"} {
		if v, present, _ := fake.readDWORD(internetSettingsKey, name); present {
			t.Errorf("ProxyEnable-like value %s left behind: %d", name, v)
		}
		if v, present, _ := fake.readString(internetSettingsKey, name); present {
			t.Errorf("string setting %s left behind: %q", name, v)
		}
	}
}

func TestEnableSystemProxyDoesNotPreserveItsOwnStaleProxy(t *testing.T) {
	fake := newFakeSysProxyStore()
	useFakeSysProxyStore(t, fake)
	// Simulate a dead previous client or a manually enabled Viaduct proxy
	// with no backup marker. A clean stop must disable the proxy, not
	// restore this dead endpoint.
	fake.writeDWORD(internetSettingsKey, "ProxyEnable", 1)
	fake.writeString(internetSettingsKey, "ProxyServer", "127.0.0.1:11091")
	if err := enableSystemProxy("127.0.0.1:11091"); err != nil {
		t.Fatal(err)
	}
	if restored, err := restoreSystemProxy(); err != nil || !restored {
		t.Fatalf("restoreSystemProxy = %v %v, want true nil", restored, err)
	}
	requireDWORDValue(t, fake, internetSettingsKey, "ProxyEnable", 0)
	if v, present, err := fake.readString(internetSettingsKey, "ProxyServer"); err != nil || present {
		t.Fatalf("ProxyServer after restore = %q present=%v err=%v, want absent", v, present, err)
	}
}

func TestRestoreStaleSystemProxyDeadOwner(t *testing.T) {
	fake := newFakeSysProxyStore()
	useFakeSysProxyStore(t, fake)
	fake.writeDWORD(internetSettingsKey, "ProxyEnable", 0)
	fake.writeString(internetSettingsKey, "ProxyServer", "old:8080")
	if err := enableSystemProxy("127.0.0.1:11091"); err != nil {
		t.Fatal(err)
	}
	if err := fake.writeDWORD(proxyBackupKey, "OwnerPID", 0); err != nil {
		t.Fatal(err)
	}
	if restored, err := restoreStaleSystemProxy(); err != nil || !restored {
		t.Fatalf("restoreStaleSystemProxy dead owner = %v %v, want true nil", restored, err)
	}
	requireDWORDValue(t, fake, internetSettingsKey, "ProxyEnable", 0)
	requireStringValue(t, fake, internetSettingsKey, "ProxyServer", "old:8080")
	requireDWORDValue(t, fake, proxyBackupKey, "Pending", 0)
}
