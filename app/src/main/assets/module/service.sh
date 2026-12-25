#!/system/bin/sh
# Zesty Capture Proxy: make the CA visible to apps on Android 14+ (conscrypt APEX store) and clear stale rules.
MODDIR=${0%/*}
CERT_SRC="$MODDIR/system/etc/security/cacerts"

until [ "$(getprop sys.boot_completed)" = "1" ]; do sleep 2; done
sleep 3

# stale capture rules never survive a reboot, but make sure
for ipt in iptables ip6tables; do
  while $ipt -w -t nat -D OUTPUT -j ZESTY_CAP 2>/dev/null; do :; done
  while $ipt -w -D OUTPUT -j ZESTY_BLK 2>/dev/null; do :; done
done

# Android 14+: trust anchors come from the conscrypt APEX. Bind a merged copy into every namespace.
if [ -d /apex/com.android.conscrypt/cacerts ]; then
  TMP=/data/local/tmp/zesty-certs
  rm -rf "$TMP"; mkdir -p "$TMP"
  cp /apex/com.android.conscrypt/cacerts/* "$TMP"/ 2>/dev/null
  cp "$CERT_SRC"/* "$TMP"/
  chown -R 0:0 "$TMP"
  chmod 644 "$TMP"/*
  chcon -R u:object_r:system_file:s0 "$TMP" 2>/dev/null

  mount --bind "$TMP" /apex/com.android.conscrypt/cacerts

  for pid in 1 $(pgrep zygote) $(pgrep zygote64); do
    [ -d "/proc/$pid/ns" ] || continue
    nsenter --mount=/proc/$pid/ns/mnt -- /bin/sh -c "mount --bind $TMP /apex/com.android.conscrypt/cacerts" 2>/dev/null
  done
fi
