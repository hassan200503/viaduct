//go:build windows

package client

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	proxyBackupKey      = `Software\Viaduct\ProxyBackup`
	proxyOverrideValue  = `<local>;127.0.0.1;localhost;[::1]`
)

type dwordSetting struct {
	present bool
	value   uint32
}

type stringSetting struct {
	present bool
	value   string
}

type sysProxySettings struct {
	enable        dwordSetting
	server        stringSetting
	override      stringSetting
	autoConfigURL stringSetting
}

type sysProxyStore interface {
	readDWORD(key, name string) (uint32, bool, error)
	readString(key, name string) (string, bool, error)
	writeDWORD(key, name string, value uint32) error
	writeString(key, name, value string) error
	deleteValue(key, name string) error
	notify() error
}

var activeSysProxyStore sysProxyStore = winSysProxyStore{}

func enableSystemProxy(addr string) error {
	return enableSystemProxyWith(activeSysProxyStore, addr)
}

func restoreSystemProxy() (bool, error) {
	return restoreSystemProxyWith(activeSysProxyStore)
}

// systemProxyMatches reports whether the live per-user proxy settings already
// point exactly at addr with no PAC URL overriding them.
func systemProxyMatches(store sysProxyStore, addr string) (bool, error) {
	enable, present, err := store.readDWORD(internetSettingsKey, "ProxyEnable")
	if err != nil {
		return false, err
	}
	if !present || enable != 1 {
		return false, nil
	}
	server, present, err := store.readString(internetSettingsKey, "ProxyServer")
	if err != nil {
		return false, err
	}
	if !present || server != addr {
		return false, nil
	}
	override, present, err := store.readString(internetSettingsKey, "ProxyOverride")
	if err != nil {
		return false, err
	}
	if !present || override != proxyOverrideValue {
		return false, nil
	}
	if _, present, err := store.readString(internetSettingsKey, "AutoConfigURL"); err != nil {
		return false, err
	} else if present {
		return false, nil
	}
	return true, nil
}

// reconcileSystemProxy re-applies the client's proxy if another program or
// the user changed it while the client is running. It returns true only when
// it had to restore the settings.
func reconcileSystemProxy(addr string) (bool, error) {
	ok, err := systemProxyMatches(activeSysProxyStore, addr)
	if err != nil || ok {
		return false, err
	}
	pending, present, err := activeSysProxyStore.readDWORD(proxyBackupKey, "Pending")
	if err != nil {
		return false, err
	}
	if !present || pending != 1 {
		return false, errors.New("client: system proxy backup is not active")
	}
	if err := enableSystemProxyWith(activeSysProxyStore, addr); err != nil {
		return false, err
	}
	return true, nil
}

func restoreStaleSystemProxy() (bool, error) {
	pending, present, err := activeSysProxyStore.readDWORD(proxyBackupKey, "Pending")
	if err != nil || !present || pending != 1 {
		return false, err
	}
	pid, have, err := activeSysProxyStore.readDWORD(proxyBackupKey, "OwnerPID")
	if err != nil {
		return false, err
	}
	if have && winProcessAlive(pid) {
		return false, nil
	}
	return restoreSystemProxyWith(activeSysProxyStore)
}

func winProcessAlive(pid uint32) bool {
	if pid == 0 {
		return false
	}
	h, err := syscall.OpenProcess(0x1000, false, pid)
	if err == nil {
		_ = syscall.CloseHandle(h)
		return true
	}
	if errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
		return true
	}
	if errors.Is(err, syscall.Errno(87)) {
		return false
	}
	return true
}

func enableSystemProxyWith(store sysProxyStore, addr string) error {
	if strings.TrimSpace(addr) == "" {
		return errors.New("client: empty HTTP proxy address for system proxy")
	}
	pending, present, err := store.readDWORD(proxyBackupKey, "Pending")
	if err != nil {
		return err
	}
	if !present || pending != 1 {
		current, err := readCurrentSysProxy(store)
		if err != nil {
			return err
		}
		// If the live proxy already points at this Viaduct endpoint, the
		// previous owner died before restoring or someone enabled it by
		// hand. Never save our own dead proxy as the "previous" state:
		// restoring it later would leave browsers pointing at a dead port.
		if current.enable.present && current.enable.value == 1 &&
			current.server.present && strings.Contains(current.server.value, addr) {
			current.enable = dwordSetting{present: true, value: 0}
			current.server = stringSetting{}
		}
		if err := saveSysProxyBackup(store, current); err != nil {
			return err
		}
	}
	if err := store.writeDWORD(proxyBackupKey, "OwnerPID", uint32(os.Getpid())); err != nil {
		return err
	}
	if err := store.writeDWORD(internetSettingsKey, "ProxyEnable", 1); err != nil {
		return err
	}
	if err := store.writeString(internetSettingsKey, "ProxyServer", addr); err != nil {
		return err
	}
	if err := store.writeString(internetSettingsKey, "ProxyOverride", proxyOverrideValue); err != nil {
		return err
	}
	if err := store.deleteValue(internetSettingsKey, "AutoConfigURL"); err != nil {
		return err
	}
	return store.notify()
}

func restoreSystemProxyWith(store sysProxyStore) (bool, error) {
	saved, pending, err := loadSysProxyBackup(store)
	if err != nil {
		return false, err
	}
	if !pending {
		return false, nil
	}
	if err := applySysProxySettings(store, saved); err != nil {
		return false, err
	}
	if err := store.writeDWORD(proxyBackupKey, "Pending", 0); err != nil {
		return true, err
	}
	if err := store.notify(); err != nil {
		return true, err
	}
	return true, nil
}

func readCurrentSysProxy(store sysProxyStore) (sysProxySettings, error) {
	var st sysProxySettings
	v, present, err := store.readDWORD(internetSettingsKey, "ProxyEnable")
	if err != nil {
		return st, err
	}
	st.enable = dwordSetting{present: present, value: v}
	s, present, err := store.readString(internetSettingsKey, "ProxyServer")
	if err != nil {
		return st, err
	}
	st.server = stringSetting{present: present, value: s}
	s, present, err = store.readString(internetSettingsKey, "ProxyOverride")
	if err != nil {
		return st, err
	}
	st.override = stringSetting{present: present, value: s}
	s, present, err = store.readString(internetSettingsKey, "AutoConfigURL")
	if err != nil {
		return st, err
	}
	st.autoConfigURL = stringSetting{present: present, value: s}
	return st, nil
}

func applySysProxySettings(store sysProxyStore, st sysProxySettings) error {
	if st.enable.present {
		if err := store.writeDWORD(internetSettingsKey, "ProxyEnable", st.enable.value); err != nil {
			return err
		}
	} else if err := store.deleteValue(internetSettingsKey, "ProxyEnable"); err != nil {
		return err
	}
	if st.server.present {
		if err := store.writeString(internetSettingsKey, "ProxyServer", st.server.value); err != nil {
			return err
		}
	} else if err := store.deleteValue(internetSettingsKey, "ProxyServer"); err != nil {
		return err
	}
	if st.override.present {
		if err := store.writeString(internetSettingsKey, "ProxyOverride", st.override.value); err != nil {
			return err
		}
	} else if err := store.deleteValue(internetSettingsKey, "ProxyOverride"); err != nil {
		return err
	}
	if st.autoConfigURL.present {
		if err := store.writeString(internetSettingsKey, "AutoConfigURL", st.autoConfigURL.value); err != nil {
			return err
		}
	} else if err := store.deleteValue(internetSettingsKey, "AutoConfigURL"); err != nil {
		return err
	}
	return nil
}

func saveSysProxyBackup(store sysProxyStore, st sysProxySettings) error {
	if err := store.writeDWORD(proxyBackupKey, "HaveProxyEnable", boolDWORD(st.enable.present)); err != nil {
		return err
	}
	if st.enable.present {
		if err := store.writeDWORD(proxyBackupKey, "ProxyEnable", st.enable.value); err != nil {
			return err
		}
	}
	if err := store.writeDWORD(proxyBackupKey, "HaveProxyServer", boolDWORD(st.server.present)); err != nil {
		return err
	}
	if st.server.present {
		if err := store.writeString(proxyBackupKey, "ProxyServer", st.server.value); err != nil {
			return err
		}
	}
	if err := store.writeDWORD(proxyBackupKey, "HaveProxyOverride", boolDWORD(st.override.present)); err != nil {
		return err
	}
	if st.override.present {
		if err := store.writeString(proxyBackupKey, "ProxyOverride", st.override.value); err != nil {
			return err
		}
	}
	if err := store.writeDWORD(proxyBackupKey, "HaveAutoConfigURL", boolDWORD(st.autoConfigURL.present)); err != nil {
		return err
	}
	if st.autoConfigURL.present {
		if err := store.writeString(proxyBackupKey, "AutoConfigURL", st.autoConfigURL.value); err != nil {
			return err
		}
	}
	return store.writeDWORD(proxyBackupKey, "Pending", 1)
}

func loadSysProxyBackup(store sysProxyStore) (sysProxySettings, bool, error) {
	var st sysProxySettings
	pending, present, err := store.readDWORD(proxyBackupKey, "Pending")
	if err != nil {
		return st, false, err
	}
	if !present || pending != 1 {
		return st, false, nil
	}
	have, _, err := store.readDWORD(proxyBackupKey, "HaveProxyEnable")
	if err != nil {
		return st, false, err
	}
	if have == 1 {
		v, present, err := store.readDWORD(proxyBackupKey, "ProxyEnable")
		if err != nil {
			return st, false, err
		}
		if !present {
			return st, false, errors.New("client: system proxy backup is missing ProxyEnable")
		}
		st.enable = dwordSetting{present: true, value: v}
	}
	have, _, err = store.readDWORD(proxyBackupKey, "HaveProxyServer")
	if err != nil {
		return st, false, err
	}
	if have == 1 {
		v, present, err := store.readString(proxyBackupKey, "ProxyServer")
		if err != nil {
			return st, false, err
		}
		if !present {
			return st, false, errors.New("client: system proxy backup is missing ProxyServer")
		}
		st.server = stringSetting{present: true, value: v}
	}
	have, _, err = store.readDWORD(proxyBackupKey, "HaveProxyOverride")
	if err != nil {
		return st, false, err
	}
	if have == 1 {
		v, present, err := store.readString(proxyBackupKey, "ProxyOverride")
		if err != nil {
			return st, false, err
		}
		if !present {
			return st, false, errors.New("client: system proxy backup is missing ProxyOverride")
		}
		st.override = stringSetting{present: true, value: v}
	}
	have, _, err = store.readDWORD(proxyBackupKey, "HaveAutoConfigURL")
	if err != nil {
		return st, false, err
	}
	if have == 1 {
		v, present, err := store.readString(proxyBackupKey, "AutoConfigURL")
		if err != nil {
			return st, false, err
		}
		if !present {
			return st, false, errors.New("client: system proxy backup is missing AutoConfigURL")
		}
		st.autoConfigURL = stringSetting{present: true, value: v}
	}
	return st, true, nil
}

func boolDWORD(v bool) uint32 {
	if v {
		return 1
	}
	return 0
}

type winSysProxyStore struct{}

const (
	regTypeSZ       = 1
	regTypeExpandSZ = 2
	regTypeDWORD    = 4
	regWriteAccess  = uint32(syscall.KEY_WRITE)
)

var (
	advapi32DLL            = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW      = advapi32DLL.NewProc("RegOpenKeyExW")
	procRegCreateKeyExW    = advapi32DLL.NewProc("RegCreateKeyExW")
	procRegQueryValueExW   = advapi32DLL.NewProc("RegQueryValueExW")
	procRegSetValueExW     = advapi32DLL.NewProc("RegSetValueExW")
	procRegDeleteValueW    = advapi32DLL.NewProc("RegDeleteValueW")
	procRegCloseKey        = advapi32DLL.NewProc("RegCloseKey")
	wininetDLL             = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW = wininetDLL.NewProc("InternetSetOptionW")
)

func (winSysProxyStore) readDWORD(key, name string) (uint32, bool, error) {
	typ, data, present, err := regReadRaw(key, name)
	if err != nil || !present {
		return 0, present, err
	}
	if typ != regTypeDWORD {
		return 0, false, fmt.Errorf("client: registry value %s\\%s has type %d, want REG_DWORD", key, name, typ)
	}
	if len(data) != 4 {
		return 0, false, fmt.Errorf("client: registry value %s\\%s has %d bytes, want 4", key, name, len(data))
	}
	return binary.LittleEndian.Uint32(data), true, nil
}

func (winSysProxyStore) readString(key, name string) (string, bool, error) {
	typ, data, present, err := regReadRaw(key, name)
	if err != nil || !present {
		return "", present, err
	}
	if typ != regTypeSZ && typ != regTypeExpandSZ {
		return "", false, fmt.Errorf("client: registry value %s\\%s has type %d, want REG_SZ", key, name, typ)
	}
	return decodeUTF16LE(data), true, nil
}

func (winSysProxyStore) writeDWORD(key, name string, value uint32) error {
	var data [4]byte
	binary.LittleEndian.PutUint32(data[:], value)
	return regWriteRaw(key, name, regTypeDWORD, data[:])
}

func (winSysProxyStore) writeString(key, name, value string) error {
	u, err := syscall.UTF16FromString(value)
	if err != nil {
		return err
	}
	data := unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), len(u)*2)
	return regWriteRaw(key, name, regTypeSZ, data)
}

func (winSysProxyStore) deleteValue(key, name string) error {
	h, err := openRegKeyAccess(key, regWriteAccess)
	if err != nil {
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	defer procRegCloseKey.Call(uintptr(h))
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	r1, _, _ := procRegDeleteValueW.Call(uintptr(h), uintptr(unsafe.Pointer(namePtr)))
	if r1 == 0 || r1 == uintptr(syscall.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	return syscall.Errno(r1)
}

func (winSysProxyStore) notify() error {
	if err := internetSetOption(39); err != nil {
		return err
	}
	return internetSetOption(37)
}

func internetSetOption(option uintptr) error {
	r1, _, e1 := procInternetSetOptionW.Call(0, option, 0, 0)
	if r1 != 0 {
		return nil
	}
	if e1 != nil && e1 != syscall.Errno(0) {
		return e1
	}
	return fmt.Errorf("client: InternetSetOptionW option %d failed", option)
}

func openRegKeyAccess(path string, access uint32) (syscall.Handle, error) {
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var h syscall.Handle
	r1, _, _ := procRegOpenKeyExW.Call(
		uintptr(syscall.HKEY_CURRENT_USER),
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		uintptr(access),
		uintptr(unsafe.Pointer(&h)),
	)
	if r1 != 0 {
		return 0, syscall.Errno(r1)
	}
	return h, nil
}

func createRegKey(path string) (syscall.Handle, error) {
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var h syscall.Handle
	var disposition uint32
	r1, _, _ := procRegCreateKeyExW.Call(
		uintptr(syscall.HKEY_CURRENT_USER),
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		0,
		0,
		uintptr(regWriteAccess),
		0,
		uintptr(unsafe.Pointer(&h)),
		uintptr(unsafe.Pointer(&disposition)),
	)
	if r1 != 0 {
		return 0, syscall.Errno(r1)
	}
	return h, nil
}

func regReadRaw(keyPath, name string) (uint32, []byte, bool, error) {
	h, err := openRegKeyAccess(keyPath, syscall.KEY_READ)
	if err != nil {
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
			return 0, nil, false, nil
		}
		return 0, nil, false, err
	}
	defer procRegCloseKey.Call(uintptr(h))
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, nil, false, err
	}
	var typ uint32
	var size uint32
	r1, _, _ := procRegQueryValueExW.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&typ)),
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == uintptr(syscall.ERROR_FILE_NOT_FOUND) {
		return 0, nil, false, nil
	}
	if r1 != 0 {
		return 0, nil, false, syscall.Errno(r1)
	}
	if size == 0 {
		return typ, nil, true, nil
	}
	data := make([]byte, size)
	r1, _, _ = procRegQueryValueExW.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&typ)),
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 != 0 {
		return 0, nil, false, syscall.Errno(r1)
	}
	if int(size) < len(data) {
		data = data[:size]
	}
	return typ, data, true, nil
}

func regWriteRaw(keyPath, name string, typ uint32, data []byte) error {
	h, err := createRegKey(keyPath)
	if err != nil {
		return err
	}
	defer procRegCloseKey.Call(uintptr(h))
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var dataPtr uintptr
	if len(data) > 0 {
		dataPtr = uintptr(unsafe.Pointer(&data[0]))
	}
	r1, _, _ := procRegSetValueExW.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(typ),
		dataPtr,
		uintptr(len(data)),
	)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}

func decodeUTF16LE(data []byte) string {
	n := len(data) / 2
	u := make([]uint16, n)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(data[2*i:])
	}
	for len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	return string(utf16.Decode(u))
}
