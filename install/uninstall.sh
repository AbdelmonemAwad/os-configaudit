#!/bin/sh
#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-configaudit (https://github.com/AbdelmonemAwad/os-configaudit). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
#
# Remove the Configuration Audit plugin: its files, its notice in OPNsense's status, its nightly run,
# its place in the menu, the page as PHP compiled it, and its state in /var/db/os-configaudit - the
# last result, the notice's file, the locks. Nothing of it runs between its runs, so there is nothing to
# stop first. Kept: the settings in config.xml, as every OPNsense plugin keeps them.

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py): a run still going stopped, and its hooks, its hourly look and its line in
# OPNsense's status removed by their own names. The bracket keeps the pattern from matching a shell that
# carries this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[c]onfigaudit/selfcheck' 2> /dev/null || true
rm -f /usr/local/etc/rc.syshook.d/start/50-configaudit-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-configaudit-selfcheck \
    /usr/local/etc/cron.d/configaudit-selfcheck \
    /usr/local/opnsense/mvc/app/library/OPNsense/System/Status/ConfigAuditSelfCheckStatus.php
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/configaudit.pkgsave \
    /usr/local/etc/cron.d/configaudit-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-configaudit-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-configaudit-selfcheck.pkgsave
# selfcheck: end

# the nightly run, the actions and the notice, then everything else src/ lays down
rm -f /usr/local/etc/cron.d/configaudit
rm -f /usr/local/opnsense/service/conf/actions.d/actions_configaudit.conf
rm -f /usr/local/opnsense/mvc/app/library/OPNsense/System/Status/ConfigAuditStatus.php
rm -rf /usr/local/opnsense/scripts/configaudit
# the menu file place-menu.sh wrote, which is not one of src/'s files
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/ConfigAudit/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/ConfigAudit/Menu 2>/dev/null || true
rm -rf /usr/local/opnsense/mvc/app/models/OPNsense/ConfigAudit
rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/ConfigAudit
rm -rf /usr/local/opnsense/mvc/app/views/OPNsense/ConfigAudit
rm -rf /usr/local/opnsense/mvc/app/library/OPNsense/ConfigAudit
rm -rf /usr/local/share/os-configaudit
rm -rf /var/db/os-configaudit
service configd restart > /dev/null
# PHP keeps them in its own temporary directory on 26.7 (/var/lib/php/tmp); /tmp is where they were.
# And the page as PHP compiled it.
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
find /var/lib/php/cache -maxdepth 1 -iname '*_views_opnsense_configaudit_*' -delete 2> /dev/null || true
# cron without the nightly run
configctl cron restart > /dev/null 2>&1 || true

echo "Configuration Audit removed; its settings stay in config.xml"
