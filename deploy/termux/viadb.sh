#!/data/data/com.termux/files/usr/bin/sh
# Viaduct one-shot bootstrap for Termux (Android).
#
# What it does (idempotent - safe to rerun):
#   1. installs proot-distro + termux-services in Termux
#   2. installs an Ubuntu ARM64 rootfs (real glibc, writable /etc)
#   3. copies the Viaduct stack into it (official zrok2, static agent+origin)
#   4. fixes DNS inside the distro (Android has no /etc/resolv.conf)
#   5. registers ONE supervised service: viaduct-stack
#      (proot session: zrok enable -> origin -> zrok access -> agent)
#   6. starts it and prints health
#
# Run inside Termux (after termux-setup-storage, tap ALLOW):
#   sh /sdcard/Download/viaduct-phone/viadb.sh
LOG="$HOME/viaduct-setup.log"
exec >> "$LOG" 2>&1
echo "=== viaduct bootstrap start $(date -u +%FT%TZ)"
echo "model=$(getprop ro.product.model 2>/dev/null) android=$(getprop ro.build.version.release 2>/dev/null)"

echo "--- step 1: termux packages"
pkg update -y || apt update -y
pkg install -y proot-distro termux-services || { echo "FATAL: pkg install failed (no phone internet?)"; exit 1; }

echo "--- step 2: locate payload"
SRC="/sdcard/Download/viaduct-phone"
if [ ! -d "$SRC" ] && [ -f /sdcard/Download/viaduct-phone.tar.gz ]; then
  tar -xzf /sdcard/Download/viaduct-phone.tar.gz -C /sdcard/Download || { echo "FATAL: tar failed"; exit 1; }
fi
if [ ! -f "$SRC/agent.json" ]; then
  echo "FATAL: no payload under /sdcard/Download (need viaduct-phone.tar.gz or viaduct-phone/)"
  exit 1
fi
ls -la "$SRC"

echo "--- step 3: ubuntu rootfs (proot-distro)"
if [ ! -d "$PREFIX/var/lib/proot-distro/installed-rootfs/ubuntu" ]; then
  proot-distro install ubuntu || { echo "FATAL: proot-distro install ubuntu failed"; exit 1; }
fi

echo "--- step 4: install the stack into the distro"
proot-distro login ubuntu -- /bin/sh -c '
set -x
mkdir -p /opt/viaduct/bin /opt/viaduct/log
cp /sdcard/Download/viaduct-phone/zrok2 /opt/viaduct/bin/
cp /sdcard/Download/viaduct-phone/viaduct-linux-arm64 /opt/viaduct/bin/viaduct
cp /sdcard/Download/viaduct-phone/viaduct-origin-linux-arm64 /opt/viaduct/bin/
cp /sdcard/Download/viaduct-phone/agent.json /opt/viaduct/
cp /sdcard/Download/viaduct-phone/ca.pem /opt/viaduct/
cp /sdcard/Download/viaduct-phone/agent.pem /opt/viaduct/
cp /sdcard/Download/viaduct-phone/agent-key.pem /opt/viaduct/
chmod +x /opt/viaduct/bin/* 2>/dev/null || true
chmod 600 /opt/viaduct/agent-key.pem
printf "nameserver 1.1.1.1\nnameserver 8.8.8.8\n" > /etc/resolv.conf
echo "proot dns:"; cat /etc/resolv.conf
' || { echo "FATAL: in-distro install failed"; exit 1; }

echo "--- step 5: termux service (supervises the whole proot session)"
ps -e 2>/dev/null | grep -q '[r]unsvdir' || {
  nohup runsvdir -P "$PREFIX/var/service" 'log: svdir' >/dev/null 2>&1 &
  sleep 2
}
svc="$PREFIX/var/service/viaduct-stack"
mkdir -p "$svc/log"
printf '#!/data/data/com.termux/files/usr/bin/sh\nexec proot-distro login ubuntu -- /bin/sh /sdcard/Download/viaduct-phone/in-distro-start.sh\n' > "$svc/run"
printf '#!/data/data/com.termux/files/usr/bin/sh\nexec svlogd .\n' > "$svc/log/run"
chmod +x "$svc/run" "$svc/log/run"

echo "--- step 6: start"
termux-wake-lock
sv up viaduct-stack || { echo "FATAL: sv up failed"; exit 1; }
sleep 10
sv status viaduct-stack

echo "--- step 7: health"
curl -s --max-time 5 http://127.0.0.1:18082/stats; echo
curl -s --max-time 5 http://127.0.0.1:19000/healthz; echo
proot-distro login ubuntu -- /bin/sh -c 'ls -la /opt/viaduct/log; echo ---; tail -5 /opt/viaduct/log/zrok.log 2>/dev/null; echo ---; /opt/viaduct/bin/zrok2 status 2>&1 | head -6'

echo "=== viaduct bootstrap end $(date -u +%FT%TZ)"
rm -f "$SRC/account-token.txt"
rm -f /sdcard/Download/viaduct-phone.tar.gz
cp "$LOG" /sdcard/Download/viaduct-setup.log 2>/dev/null || true
echo "DONE - full log in $LOG"
