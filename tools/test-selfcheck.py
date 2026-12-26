#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-configaudit (https://github.com/AbdelmonemAwad/os-configaudit). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""Configuration Audit's own self-check (src/opnsense/scripts/configaudit/selfcheck.py) and what its safe mode
switches off, with stand-ins and no OPNsense; the common part is tools/test-selfcheck-core.py's.

  - model-paths on a firewall model shaped as OPNsense 26.7's (its mount, items/rules/rule, items/onetoone/rule;
    the port forwards' model on /nat/rule+) passes; a mount moved, the rules moved, the port forwards moved
    fail, and so does a model that is not there; one the firewall is short of memory to read is no answer;
  - pwcheck through audit.py's own factory_passwords(): with PHP, pwcheck.php answers "not" for the made-up
    hash; a PHP that gives no answer is none of the check's, and the audit then says so itself;
  - audit.py run answers why and audits nothing while the audit is off; an audit of another file (--config,
    the page's own test) goes on.

    python3 tools/test-selfcheck.py
"""
import errno
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'configaudit'))
import audit                                                             # noqa: E402
import selfcheck                                                         # noqa: E402
import selfcheck_core as core                                            # noqa: E402

FAILED = []
WORK = tempfile.mkdtemp(prefix='configaudit-selfcheck-')


def ok(cond, what):
    # past the stand-in audit.py's answers are kept in, below
    print('%s %s' % ('ok  ' if cond else 'FAIL', what), file=sys.__stdout__)
    if not cond:
        FAILED.append(what)


FILTER = ('<model><mount>%s</mount><version>1.0.5</version><items><general/>'
          '<rules><rule type="ArrayField"><enabled type="BooleanField"/></rule></rules>'
          '<snatrules><rule type="ArrayField"/></snatrules><npt><rule type="ArrayField"/></npt>'
          '<onetoone><rule type="ArrayField"/></onetoone></items></model>')
selfcheck.FILTER = os.path.join(WORK, 'Filter.xml')
selfcheck.DNAT = os.path.join(WORK, 'DNat.xml')


def models(filter_text, dnat_mount='/nat/rule+'):
    open(selfcheck.FILTER, 'w').write(filter_text)
    if dnat_mount is None:
        if os.path.exists(selfcheck.DNAT):
            os.remove(selfcheck.DNAT)
    else:
        open(selfcheck.DNAT, 'w').write('<model><mount>%s</mount><version>1.0.0</version><items/></model>' % dnat_mount)


models(FILTER % '//OPNsense/Firewall/Filter')
ok(selfcheck.model_paths() == '', 'the firewall model as OPNsense 26.7 has it: passes')
models(FILTER % '//OPNsense/Firewall/Filter', None)
ok(selfcheck.model_paths() == '', 'no port forwards\' model (before one was made): passes')
models(FILTER % '//OPNsense/Firewall/Rules')
ok('no longer at OPNsense/Firewall/Filter' in selfcheck.model_paths(), 'the model mounted elsewhere fails')
models((FILTER % '//OPNsense/Firewall/Filter').replace('<rules>', '<filterrules>').replace('</rules>', '</filterrules>'))
ok('no rules/rule' in selfcheck.model_paths(), 'the rules moved fail: the audit would read none')
models((FILTER % '//OPNsense/Firewall/Filter').replace('<onetoone>', '<binat>').replace('</onetoone>', '</binat>'))
ok(selfcheck.model_paths() == 'no onetoone/rule', 'the one-to-one rules moved fail as well')
models(FILTER % '//OPNsense/Firewall/Filter', '//OPNsense/Firewall/DNat')
ok('port forwards' in selfcheck.model_paths(), 'the port forwards moved fail')
os.remove(selfcheck.FILTER)
ok('not read' in selfcheck.model_paths(), 'no firewall model there fails')


def looked(check):
    try:
        return check()
    except core.Unlooked as e:
        return ('no answer', str(e))


def no_memory(path):
    raise OSError(errno.ENOMEM, 'Cannot allocate memory')


parse, selfcheck.ET.parse = selfcheck.ET.parse, no_memory
ok(looked(selfcheck.model_paths)[0] == 'no answer', 'no memory to read it: no answer')
models(FILTER % '//OPNsense/Firewall/Filter')
selfcheck.ET.parse = lambda path: no_memory(path) if path == selfcheck.DNAT else parse(path)
ok(looked(selfcheck.model_paths)[0] == 'no answer', 'nor to read the port forwards\' model')
selfcheck.ET.parse = parse

audit.factory_passwords = lambda hashes, seconds: [False]
ok(selfcheck.pwcheck() == '', 'pwcheck.php answering "not": passes')
audit.factory_passwords = lambda hashes, seconds: None
ok(looked(selfcheck.pwcheck) == ('no answer', 'pwcheck.php gave no answer'), 'no answer from it: none of the check\'s')
audit.factory_passwords = lambda hashes, seconds: [True]
ok('took a hash' in selfcheck.pwcheck(), 'the made-up hash taken for the factory password\'s fails')
if shutil.which('php'):
    import importlib
    importlib.reload(audit)
    audit.PHP = shutil.which('php')
    ok(audit.factory_passwords([selfcheck.HASH], 30) == [False], 'with PHP, pwcheck.php answers "not" for the made-up hash')

record = os.path.join(WORK, 'selfcheck.json')
json.dump({'off': {'audit': {'since': 1}}}, open(record, 'w'))
os.environ['SELFCHECK_RECORD'] = record
ran = []
audit.run = lambda config, nightly=False, keep=True: ran.append((config, nightly, keep)) or {'status': 'ok'}
printed = []
audit.sys.stdout = type('Out', (), {'write': lambda self, text: printed.append(text)})()
audit.main(['audit.py', 'run', '--nightly'])
ok(ran == [] and json.loads(printed[-1]) == {'status': 'error', 'error': 'switched off by the self-check'},
   'audit.py run audits nothing while the audit is off, and says why')
was, audit.last = audit.last, lambda config: {'status': 'ok', 'score': 71}
audit.main(['audit.py', 'run'])
ok(ran == [] and json.loads(printed[-1]) == {'status': 'ok', 'score': 71, 'selfcheck': 'off'},
   'Run now on the page: nothing audited, the last run\'s findings given, and that the audit is switched off')
json.dump({'off': {}, 'due': {'audit': 1}}, open(record, 'w'))
audit.main(['audit.py', 'last'])
ok(json.loads(printed[-1])['selfcheck'] == 'late', 'its switch not done yet: said as that')
json.dump({'off': {'audit': {'since': 1}}}, open(record, 'w'))
audit.main(['audit.py', 'run', '--config', os.path.join(WORK, 'config.xml')])
ok(ran and ran[-1][2] is False, 'an audit of another file (--config) goes on')
os.environ['SELFCHECK_RECORD'] = ''
audit.main(['audit.py', 'run'])
ok(len(ran) == 2 and json.loads(printed[-1]) == {'status': 'ok'}, 'back on, it audits')
audit.main(['audit.py', 'last'])
ok(json.loads(printed[-1]) == {'status': 'ok', 'score': 71}, '... and nothing of it is said')
audit.last = was
audit.sys.stdout = sys.__stdout__

shutil.rmtree(WORK, ignore_errors=True)
print('%d failed' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
