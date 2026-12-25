#!/system/bin/sh
# Magisk/KernelSU/APatch module customize script
ui_print "- Zesty Capture Proxy: system CA module"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm_recursive "$MODPATH/system/etc/security/cacerts" 0 0 0755 0644 u:object_r:system_security_cacerts_file:s0
