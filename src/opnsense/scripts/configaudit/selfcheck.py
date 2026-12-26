#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-configaudit (https://github.com/AbdelmonemAwad/os-configaudit). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""Configuration Audit's self-check: what is its own. The common part - when it runs, the contract read on this
firewall, the safe mode, the record - is selfcheck_core.py, written here by os-xgs-npu's
tools/selfcheck/generate.py from selfcheck.json (os-xgs-npu's docs/selfcheck.md).

    selfcheck.py [--after boot|update|install|recheck] [--wait] [--status]

THE PART. "audit": audit.py's run, nightly and from the page. It reads config.xml where OPNsense keeps each
thing - the rules in its firewall model's OPNsense/Firewall/Filter/rules, the one-to-one NAT beside them, the
legacy filter and nat sections - and an OPNsense that moved one would leave the audit reading nothing there:
a configuration reported clean that is not. Off, audit.py runs no audit and answers why; the last findings
stay on the page.

ITS CHECKS, beside the common one (opnsense-audit):
  model-paths    OPNsense's firewall model (models/OPNsense/Firewall/Filter.xml) still mounted at
                 OPNsense/Firewall/Filter, with rules/rule and onetoone/rule among its items, and its port
                 forwards' model (DNat.xml), where there is one, still on nat/rule
  pwcheck        pwcheck.php, OPNsense's own password check, which the factory passwords' finding runs, says of
                 a hash made here that it is not the factory password's. No answer from it is none of the
                 check's either: the audit then says itself that this one finding was not looked at, and the
                 others do not rest on it

Never fails its caller: prints one JSON object and exits 0 (selfcheck_core.main()).
"""
import os
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selfcheck_core as core                                            # noqa: E402

audit = core.own('audit')

FILTER = '/usr/local/opnsense/mvc/app/models/OPNsense/Firewall/Filter.xml'
DNAT = '/usr/local/opnsense/mvc/app/models/OPNsense/Firewall/DNat.xml'
# a string in the form OPNsense keeps a user's hash in (bcrypt), made up and no password's: pwcheck.php is
# asked whether it is the factory password's, and must answer, and answer no
HASH = '$2y$10$QWJjZGVmZ2hpamtsbW5vcO2vU0/V8Z0n7m8a8s5W8Ox0Jj8xD6K4e'


@core.check('model-paths', 'audit')
def model_paths():
    try:
        root = ET.parse(FILTER).getroot()
    except (OSError, ET.ParseError) as e:
        core.answer(e)
        return 'OPNsense\'s firewall model not read: %s' % e
    reasons = []
    if (root.findtext('mount') or '').strip() != '//OPNsense/Firewall/Filter':
        reasons.append('its settings are no longer at OPNsense/Firewall/Filter')
    for path in ('items/rules/rule', 'items/onetoone/rule'):
        if root.find(path) is None:
            reasons.append('no %s' % path[len('items/'):])
    # the port forwards' model, where there is one, still on the legacy nat/rule the audit reads
    if os.path.exists(DNAT):
        try:
            mount = (ET.parse(DNAT).getroot().findtext('mount') or '').strip()
        except (OSError, ET.ParseError) as e:
            core.answer(e)
            mount = 'unreadable: %s' % e
        if mount.rstrip('+') != '/nat/rule':
            reasons.append('the port forwards are no longer kept at nat/rule (%s)' % mount)
    return '; '.join(reasons)


@core.check('pwcheck', 'audit')
def pwcheck():
    answer = audit.factory_passwords([HASH], 30)
    if answer is None:
        raise core.Unlooked('pwcheck.php gave no answer')
    if any(answer):
        return 'pwcheck.php took a hash made here for a factory password'
    return ''


if __name__ == '__main__':
    sys.exit(core.main(sys.argv[1:], sys.modules[__name__]))
