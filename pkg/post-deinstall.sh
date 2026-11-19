#!/bin/sh
# Copyright (C) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
#
# Run by pkg(8) after the files of os-configaudit have been removed. Nothing of the plugin runs
# between its runs, so nothing was stopped before. Kept: the settings in config.xml.
#
# Should pkg run it in an upgrade, where nothing is to go, PKG_UPGRADE is set: the last result, the
# notice's file and the menu stay, and the new package's post-install writes the menu again.
if [ -n "${PKG_UPGRADE}" ]; then
	exit 0
fi

if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php remove os-configaudit > /dev/null 2>&1 || true
fi

if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_DEINSTALL
fi

# The menu file place-menu.sh wrote is not one of the package's files, so pkg left it, and the
# model's directory with it. The menu is cached by PHP in /var/lib/php/tmp on 26.7, in /tmp before;
# the page as PHP compiled it, in /var/lib/php/cache.
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/ConfigAudit/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/ConfigAudit/Menu /usr/local/opnsense/mvc/app/models/OPNsense/ConfigAudit 2>/dev/null || true
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /tmp/opnsense_menu_cache.xml
find /var/lib/php/cache -maxdepth 1 -iname '*_views_opnsense_configaudit_*' -delete 2> /dev/null || true

# Nor what Python compiles beside a script it imports, which would keep the scripts' directory; nor
# the last result, the notice's file and the locks in /var/db; nor what the self-update keeps. The
# plugin's own directories go once empty: pkg removes the files it laid down, and not every directory.
rm -rf /usr/local/opnsense/scripts/configaudit/__pycache__ /var/db/os-configaudit /usr/local/share/os-configaudit
for d in /usr/local/opnsense/scripts/configaudit /usr/local/opnsense/mvc/app/library/OPNsense/ConfigAudit \
    /usr/local/opnsense/mvc/app/controllers/OPNsense/ConfigAudit /usr/local/opnsense/mvc/app/models/OPNsense/ConfigAudit \
    /usr/local/opnsense/mvc/app/views/OPNsense/ConfigAudit; do
	[ -d "${d}" ] && find "${d}" -depth -type d -empty -delete 2> /dev/null
done

# cron without the nightly run
[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl cron restart > /dev/null 2>&1 || true

echo "Configuration Audit removed; its settings stay in config.xml"
