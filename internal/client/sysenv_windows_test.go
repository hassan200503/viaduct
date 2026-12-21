//go:build windows

package client

import (
	"os"
	"testing"
)

func stubEnvNotify(t *testing.T) *int {
	t.Helper()
	old := notifyEnvChange
	n := 0
	notifyEnvChange = func() error {
		n++
		return nil
	}
	t.Cleanup(func() { notifyEnvChange = old })
	return &n
}

func requireEnvValue(t *testing.T, fake *fakeSysProxyStore, name, want string) {
	t.Helper()
	requireStringValue(t, fake, `Environment`, name, want)
}

func TestEnableSystemEnvProxyBacksUpAndRestores(t *testing.T) {
	fake := newFakeSysProxyStore()
	notifies := stubEnvNotify(t)
	fake.writeString(`Environment`, "HTTP_PROXY", "http://old:8080")
	fake.writeString(`Environment`, "NO_PROXY", "old-bypass")

	if err := enableSystemEnvProxyWith(fake, "127.0.0.1:11091"); err != nil {
		t.Fatal(err)
	}
	requireDWORDValue(t, fake, envProxyBackupKey, "Pending", 1)
	requireDWORDValue(t, fake, envProxyBackupKey, "OwnerPID", uint32(os.Getpid()))
	requireDWORDValue(t, fake, envProxyBackupKey, "HaveHTTP_PROXY", 1)
	requireDWORDValue(t, fake, envProxyBackupKey, "HaveHTTPS_PROXY", 0)
	requireStringValue(t, fake, envProxyBackupKey, "HTTP_PROXY", "http://old:8080")
	requireStringValue(t, fake, envProxyBackupKey, "NO_PROXY", "old-bypass")
	requireEnvValue(t, fake, "HTTP_PROXY", "http://127.0.0.1:11091")
	requireEnvValue(t, fake, "HTTPS_PROXY", "http://127.0.0.1:11091")
	requireEnvValue(t, fake, "ALL_PROXY", "http://127.0.0.1:11091")
	requireEnvValue(t, fake, "NO_PROXY", "localhost,127.0.0.1,::1")
	if *notifies != 1 {
		t.Fatalf("notifies = %d, want 1", *notifies)
	}

	// Re-enabling while already active (e.g. a proxy address change) must
	// keep the ORIGINAL backup so the user's real settings are never lost.
	if err := enableSystemEnvProxyWith(fake, "127.0.0.1:11092"); err != nil {
		t.Fatal(err)
	}
	requireStringValue(t, fake, envProxyBackupKey, "HTTP_PROXY", "http://old:8080")
	requireEnvValue(t, fake, "HTTP_PROXY", "http://127.0.0.1:11092")
	requireStringValue(t, fake, envProxyBackupKey, "ActiveHTTP_PROXY", "http://127.0.0.1:11092")

	restored, active, err := restoreSystemEnvProxyWith(fake)
	if err != nil || !restored {
		t.Fatalf("restore = %v %v", restored, err)
	}
	requireEnvValue(t, fake, "HTTP_PROXY", "http://old:8080")
	requireEnvValue(t, fake, "NO_PROXY", "old-bypass")
	if _, present, _ := fake.readString(`Environment`, "HTTPS_PROXY"); present {
		t.Fatal("HTTPS_PROXY should be deleted (it did not exist before)")
	}
	if _, present, _ := fake.readString(`Environment`, "ALL_PROXY"); present {
		t.Fatal("ALL_PROXY should be deleted (it did not exist before)")
	}
	requireDWORDValue(t, fake, envProxyBackupKey, "Pending", 0)
	if got := active.values["HTTP_PROXY"]; !got.present || got.value != "http://127.0.0.1:11092" {
		t.Fatalf("active snapshot = %+v", got)
	}

	if restored, _, err := restoreSystemEnvProxyWith(fake); err != nil || restored {
		t.Fatalf("second restore = %v %v, want no-op", restored, err)
	}
}

func TestReconcileSystemEnvProxyRestoresExternalChange(t *testing.T) {
	fake := newFakeSysProxyStore()
	notifies := stubEnvNotify(t)
	fake.writeString(`Environment`, "HTTP_PROXY", "http://old:8080")
	if err := enableSystemEnvProxyWith(fake, "127.0.0.1:11091"); err != nil {
		t.Fatal(err)
	}
	before := *notifies
	changed, err := reconcileSystemEnvProxyWith(fake, "127.0.0.1:11091")
	if err != nil || changed {
		t.Fatalf("reconcile with correct env = %v %v, want false nil", changed, err)
	}
	if *notifies != before {
		t.Fatal("reconcile notified when environment already matched")
	}

	// Simulate a tool or the user removing the proxy variable.
	fake.deleteValue(`Environment`, "HTTP_PROXY")
	changed, err = reconcileSystemEnvProxyWith(fake, "127.0.0.1:11091")
	if err != nil || !changed {
		t.Fatalf("reconcile after external change = %v %v, want true nil", changed, err)
	}
	requireEnvValue(t, fake, "HTTP_PROXY", "http://127.0.0.1:11091")
	requireStringValue(t, fake, envProxyBackupKey, "HTTP_PROXY", "http://old:8080")
	if restored, _, err := restoreSystemEnvProxyWith(fake); err != nil || !restored {
		t.Fatalf("restore = %v %v, want true nil", restored, err)
	}
	requireEnvValue(t, fake, "HTTP_PROXY", "http://old:8080")
}

func TestEnableSystemEnvProxyRejectsEmptyAddress(t *testing.T) {
	fake := newFakeSysProxyStore()
	stubEnvNotify(t)
	if err := enableSystemEnvProxyWith(fake, "  "); err == nil {
		t.Fatal("expected an error for an empty proxy address")
	}
}

func TestProxyEnvValues(t *testing.T) {
	v := proxyEnvValues("127.0.0.1:11091")
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if v[name] != "http://127.0.0.1:11091" {
			t.Fatalf("%s = %q", name, v[name])
		}
	}
	if v["NO_PROXY"] != "localhost,127.0.0.1,::1" {
		t.Fatalf("NO_PROXY = %q", v["NO_PROXY"])
	}
}
