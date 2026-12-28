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
"""The audit (src/opnsense/scripts/configaudit/audit.py) against a clean configuration and against
copies of it with one fault planted each.

tools/fixtures/config.xml is in the shape of OPNsense 26.7.9's configuration, and clean: no check
finds anything in it. Each fault below is written into a copy, and must be found once, under its
check, naming its object and the page that fixes it, with nothing else found. Besides: which
interfaces face outside, OPNsense's own choice of the anti-lockout rule's interface, ports, aliases
and interface groups, the factory password through PHP's password_verify (hashes made here, with a
new salt, bcrypt and Argon2id), SSH keys read from their own encoding, API keys in both of config.xml's shapes, the XGS
group through stand-ins of os-xgs-npu, the score and the findings accepted, the notice's file, the
nightly run turned off, PHP missing or failing, a configuration that cannot be read, the file never
changed, and nothing secret - no hash, key, seed, secret, description or address - in anything the
audit says or keeps.

    python3 tools/test-audit.py     (Linux or FreeBSD: fcntl and syslog; PHP for the factory password)"""
import base64
import contextlib
import copy
import fcntl
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'configaudit', 'audit.py')
FIXTURE = os.path.join(ROOT, 'tools', 'fixtures', 'config.xml')
PHP = shutil.which('php')

spec = importlib.util.spec_from_file_location('audit', SCRIPT)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


class Recorder:
    """syslog, written down."""
    LOG_PID = LOG_DAEMON = LOG_NOTICE = 0
    lines = []

    names = []

    @classmethod
    def openlog(cls, name, *args):
        cls.names.append(name)

    @classmethod
    def syslog(cls, priority, message):
        cls.lines.append(message)


TMP = tempfile.mkdtemp(prefix='test-audit.')
audit.syslog = Recorder
audit.STATE = os.path.join(TMP, 'state')
audit.XGS_MODEL = os.path.join(TMP, 'no-xgs', 'XGS.xml')
audit.PHP = PHP or os.path.join(TMP, 'no-php')
CHECKS = audit.load_checks()
NOW = time.time()


# --- making configurations -------------------------------------------------------------------------

def fixture():
    return ET.parse(FIXTURE)


def sub(parent, tag, value=None, **attrs):
    node = ET.SubElement(parent, tag, attrs)
    if value is not None:
        node.text = value
    return node


def node(root, path):
    found = root
    for part in path.split('/'):
        nxt = found.find(part)
        found = nxt if nxt is not None else sub(found, part)
    return found


def drop(root, path):
    parent_path, _, tag = path.rpartition('/')
    parent = root.find(parent_path) if parent_path else root
    for found in list(parent.findall(tag)) if parent is not None else []:
        parent.remove(found)


def rule(root, uuid, **fields):
    values = {'enabled': '1', 'action': 'pass', 'quick': '1', 'interfacenot': '0', 'interface': 'wan',
              'direction': 'in', 'ipprotocol': 'inet', 'protocol': 'any', 'source_net': 'any',
              'source_not': '0', 'destination_net': 'any', 'destination_not': '0'}
    values.update(fields)
    found = sub(root.find('OPNsense/Firewall/Filter/rules'), 'rule', uuid=uuid)
    for key, value in values.items():
        sub(found, key, value)
    return found


def forward(root, uuid=None, target='192.0.2.10', port='3389', local=None, **fields):
    found = sub(root.find('nat'), 'rule', **({'uuid': uuid} if uuid else {}))
    sub(found, 'interface', fields.pop('interface', 'wan'))
    sub(found, 'protocol', fields.pop('protocol', 'tcp'))
    source = sub(found, 'source')
    if fields.pop('source_any', True):
        sub(source, 'network', 'any')
    else:
        sub(source, 'network', '203.0.113.0/24')
    destination = sub(found, 'destination')
    sub(destination, 'network', 'wanip')
    sub(destination, 'port', port)
    sub(found, 'target', target)
    sub(found, 'local-port', port if local is None else local)
    for key, value in fields.items():
        sub(found, key, value)
    return found


def user(root, name, uid, password=None, **fields):
    found = sub(root.find('system'), 'user')
    sub(found, 'name', name)
    sub(found, 'uid', uid)
    sub(found, 'scope', 'user')
    sub(found, 'password', password or '$2y$11$madeupmadeupmadeupmadeOmadeupmadeupmadeupmadeupXYZ')
    for key, value in fields.items():
        sub(found, key, value)
    return found


def hash_of_factory(kind):
    done = subprocess.run([PHP, '-r', 'echo password_hash("opnsense", %s);' % kind], capture_output=True, text=True)
    return done.stdout.strip()


def bcrypt_of_factory():
    return hash_of_factory('PASSWORD_BCRYPT, ["cost" => 10]')


def ssh_string(data):
    return len(data).to_bytes(4, 'big') + data


def mpint(n):
    raw = n.to_bytes((n.bit_length() + 8) // 8, 'big')
    return ssh_string(raw)


def rsa_line(bits, comment='made-up'):
    """An ssh-rsa public key line of this size: a random odd modulus with its top bit set - only its
    size is read, and it opens nothing."""
    n = int.from_bytes(os.urandom(bits // 8), 'big') | (1 << (bits - 1)) | 1
    blob = ssh_string(b'ssh-rsa') + mpint(65537) + mpint(n)
    return 'ssh-' + 'rsa ' + base64.b64encode(blob).decode() + ' ' + comment


def typed_line(kind):
    blob = ssh_string(kind.encode()) + ssh_string(os.urandom(32))
    return kind + ' ' + base64.b64encode(blob).decode() + ' made-up'


def b64(text):
    return base64.b64encode(text.encode()).decode()


def write(tree, name='config.xml'):
    path = os.path.join(TMP, name)
    tree.write(path, encoding='utf-8', xml_declaration=True)
    return path


def found(tree, name='config.xml'):
    """{(check, ref)} of a run on this configuration, kept nowhere."""
    shown = audit.run(write(tree, name), keep=False)
    return {(f['check'], f['ref']) for f in shown.get('findings', [])}, shown


def planted(name, mutate, want):
    tree = fixture()
    mutate(tree.getroot())
    got, shown = found(tree)
    check(name, sorted(got), sorted(want))
    return shown


# --- the clean configuration ------------------------------------------------------------------------

clean, shown = found(fixture())
check('the clean configuration: no finding, score 100', (sorted(clean), shown['score'], shown['status']),
      ([], 100, 'ok'))
check('the clean configuration: wan faces outside; lan (idassoc6), the DMZ and lo0 do not',
      (shown['outside'], shown['added'], shown['users'], shown['xgs']), (['wan'], [], 1, False))
if not PHP:
    check('PHP to check the factory password (CI installs it)', None, 'php')
else:
    check('the clean configuration: root\'s hash asked of PHP, not the factory password', shown['notes'], [])

# --- each fault, found once ------------------------------------------------------------------------

R1 = '11111111-1111-4111-8111-111111111111'
R2 = '22222222-2222-4222-8222-222222222222'
shown = planted('R1: a pass rule from any to any on wan', lambda r: rule(r, R1), [('R1', R1)])
check('R1: the rule, by its uuid as the search of Firewall: Rules (filter_rule.volt reads #search=)',
      shown['findings'][0]['link'], '/ui/firewall/filter#search=' + R1)
planted('R1: TCP alone, no port, is open to everything too', lambda r: rule(r, R1, protocol='TCP'), [('R1', R1)])
planted('R1: the source an alias holding 0.0.0.0/0', lambda r: rule(r, R1, source_net='EveryNet'), [('R1', R1)])
planted('R1: a floating rule, on no interface', lambda r: rule(r, R1, interface=''), [('R1', R1)])
planted('R1: every interface but lan - wan with it', lambda r: rule(r, R1, interface='lan', interfacenot='1'),
        [('R1', R1)])


def group_rule(r):
    entry = sub(node(r, 'ifgroups'), 'ifgroupentry')
    sub(entry, 'ifname', 'Uplinks')
    sub(entry, 'members', 'wan opt1')
    rule(r, R1, interface='Uplinks')


planted('R1: on an interface group that holds wan', group_rule, [('R1', R1)])
planted('R1: direction both', lambda r: rule(r, R1, direction='any'), [('R1', R1)])
planted('not R1: the same rule on lan', lambda r: rule(r, R1, interface='lan'), [])
planted('not R1: out, not in', lambda r: rule(r, R1, direction='out'), [])
planted('not R1: a block rule', lambda r: rule(r, R1, action='block'), [])
planted('not R1: switched off', lambda r: rule(r, R1, enabled='0'), [])
planted('not R1: a source given', lambda r: rule(r, R1, source_net='203.0.113.0/24'), [])
planted('not R1: the source negated', lambda r: rule(r, R1, source_not='1'), [])
planted('not R1: ICMP only', lambda r: rule(r, R1, protocol='ICMP'), [])
planted('not R1: one port', lambda r: rule(r, R1, protocol='TCP', destination_port='25'), [])
# "any" in a port field is every port, as Rule.php writes it for pf (no port at all); so is 1 to 65535
planted('R1: the port written any', lambda r: rule(r, R1, protocol='TCP', destination_port='any'), [('R1', R1)])
planted('R1: the ports 1 to 65535', lambda r: rule(r, R1, protocol='TCP', destination_port='1-65535'), [('R1', R1)])


def all_ports_alias(r):
    alias = sub(r.find('OPNsense/Firewall/Alias/aliases'), 'alias', uuid='2d2e8f6a-4c9b-4dae-9e3f-5a7b9c1d3e4f')
    sub(alias, 'enabled', '1')
    sub(alias, 'name', 'AllPorts')
    sub(alias, 'type', 'port')
    sub(alias, 'content', '1:65535')
    rule(r, R1, protocol='TCP', destination_port='AllPorts')


planted('R1: a port alias of every port', all_ports_alias, [('R1', R1)])


# A rule that names an alias switched off matches nothing by it: pf has an empty table, or a range no port is in.
def alias_off(name, make):
    def mutate(r):
        make(r)
        for alias in r.findall('OPNsense/Firewall/Alias/aliases/alias'):
            if alias.findtext('name') == name:
                alias.find('enabled').text = '0'
    return mutate


planted('not R1: the source an alias holding 0.0.0.0/0, switched off',
        alias_off('EveryNet', lambda r: rule(r, R1, source_net='EveryNet')), [])
planted('not R1: a port alias of every port, switched off', alias_off('AllPorts', all_ports_alias), [])
planted('not R2: a port alias holding 443, switched off',
        alias_off('WebPorts', lambda r: rule(r, R2, protocol='TCP', destination_net='(self)', destination_port='WebPorts')), [])
planted('R1: the source port written any limits nothing', lambda r: rule(r, R1, source_port='any'), [('R1', R1)])
planted('not R1: a source port given', lambda r: rule(r, R1, source_port='1024-65535'), [])
planted('not R1: every interface but wan', lambda r: rule(r, R1, interface='wan', interfacenot='1'), [])
planted('R2: This Firewall on 443, the web GUI\'s port',
        lambda r: rule(r, R2, protocol='TCP', destination_net='(self)', destination_port='443'), [('R2', R2)])
planted('R2: This Firewall on every port', lambda r: rule(r, R2, protocol='TCP', destination_net='(self)'),
        [('R2', R2)])
planted('R2: a port alias holding 443', lambda r: rule(r, R2, protocol='TCP', destination_net='(self)',
                                                       destination_port='WebPorts'), [('R2', R2)])
# A forward's or another rule's tag, matched: what the rule takes is what they tagged, not everything.
planted('not R1: any to any with a local tag to match', lambda r: rule(r, R1, tagged='FORWARDED'), [])
planted('not R2: This Firewall on 443 with a local tag to match',
        lambda r: rule(r, R2, protocol='TCP', destination_net='(self)', destination_port='443', tagged='FORWARDED'), [])
planted('R1: a tag set on what the rule passes narrows nothing', lambda r: rule(r, R1, tag='FROMWAN', tagged=''),
        [('R1', R1)])


def gui_moved(r):
    sub(r.find('system/webgui'), 'port', '8443')
    rule(r, R2, protocol='TCP', destination_net='(self)', destination_port='443')


planted('not R2: 443 when the web GUI is on 8443', gui_moved, [])


def ssh_exposed(r):
    ssh = r.find('system/ssh')
    sub(ssh, 'enabled', 'enabled')
    sub(ssh, 'interfaces', 'lan')
    rule(r, R2, protocol='TCP', destination_net='(self)', destination_port='22')


planted('R2: 22 with SSH on', ssh_exposed, [('R2', R2)])
planted('not R2: 22 with SSH off', lambda r: rule(r, R2, protocol='TCP', destination_net='(self)',
                                                  destination_port='22'), [])
planted('not R2: UDP to 443', lambda r: rule(r, R2, protocol='UDP', destination_net='(self)',
                                             destination_port='443'), [])


# A destination wider than This Firewall holds the firewall's own address on the interface the rule
# is on: "any" and the interface's network reach the web GUI or SSH wherever it listens there.
def ssh_everywhere(r):
    sub(r.find('system/ssh'), 'enabled', 'enabled')


def wide(destination, port, setup=None, **fields):
    def mutate(r):
        if setup:
            setup(r)
        rule(r, R2, protocol='TCP', destination_net=destination, destination_port=port, **fields)
    return mutate


# One of the firewall's own addresses, named: the web GUI and SSH answer there only where they listen, and
# another service - a site published on wan's 443, say - may have the port where they do not.
def gui_on(*keys):
    return lambda r: setattr(r.find('system/webgui/interfaces'), 'text', ','.join(keys))


def second_address(r):
    vip = sub(node(r, 'virtualip'), 'vip', uuid='77777777-7777-4777-8777-777777777777')
    sub(vip, 'interface', 'wan')
    sub(vip, 'mode', 'ipalias')
    sub(vip, 'subnet', '203.0.113.9')
    sub(vip, 'subnet_bits', '32')


planted('R2: wan\'s address, by name https, the web GUI on wan too', wide('wanip', 'https', gui_on('lan', 'wan')),
        [('R2', R2)])
planted('R2: one of the firewall\'s own addresses, on a range taking 443, the web GUI on its interface',
        wide('198.51.100.1', '400:500', gui_on('opt1')), [('R2', R2)])
planted('R2: lan\'s own address from wan, where the web GUI listens', wide('192.0.2.1', '443'), [('R2', R2)])
planted('R2: wan\'s address on 443, the web GUI on every interface',
        wide('wanip', '443', lambda r: drop(r, 'system/webgui/interfaces')), [('R2', R2), ('M3', '')])
planted('R2: a virtual address of wan, the web GUI on wan',
        wide('203.0.113.9', '443', lambda r: (second_address(r), gui_on('wan')(r))), [('R2', R2)])
planted('R2: the loopback address, where both listen besides the interfaces chosen', wide('127.0.0.1', '443'), [('R2', R2)])
planted('R2: IPv6\'s, in a configuration without a loopback interface', wide('::1', '443', lambda r: drop(r, 'interfaces/lo0')),
        [('R2', R2)])
planted('not R2: wan\'s address on 443, the web GUI on lan alone', wide('wanip', '443'), [])
planted('not R2: one of the firewall\'s own addresses, the web GUI on lan alone', wide('198.51.100.1', '443'), [])
planted('not R2: a virtual address of wan, the web GUI on lan alone', wide('203.0.113.9', '443', second_address), [])
planted('not R2: wan\'s address on 22, SSH on lan alone',
        wide('wanip', '22', lambda r: (ssh_everywhere(r), sub(r.find('system/ssh'), 'interfaces', 'lan'))), [])
planted('R2: wan\'s address on 22, SSH on lan and wan',
        wide('wanip', '22', lambda r: (ssh_everywhere(r), sub(r.find('system/ssh'), 'interfaces', 'lan,wan'))),
        [('R2', R2)])
planted('not R2: wan\'s address negated', wide('wanip', '443', gui_on('wan'), destination_not='1'), [])


shown = planted('R2: any on 22, SSH listening on every interface', wide('any', '22', ssh_everywhere),
                [('R2', R2), ('M7', '')])
check('R2: any on 22 costs what This Firewall on 22 costs (15 and M7\'s 1)', shown['score'], 84)
planted('R2: This Firewall on 22, SSH on every interface - the same score', wide('(self)', '22', ssh_everywhere),
        [('R2', R2), ('M7', '')])
planted('R2: wan\'s network on 22, SSH on every interface', wide('wan', '22', ssh_everywhere), [('R2', R2), ('M7', '')])
planted('R2: any on 443, the web GUI on every interface',
        wide('any', '443', lambda r: drop(r, 'system/webgui/interfaces')), [('R2', R2), ('M3', '')])
planted('R2: an alias of everything on 443, the web GUI on lan and wan',
        wide('EveryNet', '443', lambda r: setattr(r.find('system/webgui/interfaces'), 'text', 'lan,wan')),
        [('R2', R2)])
planted('R2: a floating rule to any on 443, the web GUI on every interface',
        wide('any', '443', lambda r: drop(r, 'system/webgui/interfaces'), interface=''), [('R2', R2), ('M3', '')])


def wan_static(r):
    wan = r.find('interfaces/wan')
    wan.find('ipaddr').text = '203.0.113.2'
    sub(wan, 'subnet', '28')
    sub(wan, 'gateway', 'WAN_GW')
    ssh_everywhere(r)


planted('R2: a network holding wan\'s own address, on 22, SSH on every interface', wide('203.0.113.0/28', '22', wan_static),
        [('R2', R2), ('M7', '')])
planted('not R2: any on 443, the web GUI on lan alone', wide('any', '443'), [])
planted('not R2: any on 22, SSH on lan alone',
        wide('any', '22', lambda r: (ssh_everywhere(r), sub(r.find('system/ssh'), 'interfaces', 'lan'))), [])
planted('not R2: lan\'s network on 443 from wan, the web GUI on every interface - it holds no address of wan',
        wide('lan', '443', lambda r: drop(r, 'system/webgui/interfaces')), [('M3', '')])
planted('not R2: any on 22 with SSH off', wide('any', '22'), [])
planted('not R2: a network that does not hold wan\'s address',
        wide('198.51.100.0/24', '22', wan_static), [('M7', '')])


def legacy(r):
    sub(sub(r.find('filter'), 'rule'), 'type', 'pass')
    sub(sub(r.find('filter'), 'rule'), 'type', 'block')


shown = planted('R3: two rules of the old kind', legacy, [('R3', '')])
check('R3: counted, the migration page', [(f['count'], f['link']) for f in shown['findings']],
      [(2, '/ui/firewall/migration')])
shown = planted('R4: bogons not blocked on wan', lambda r: drop(r, 'interfaces/wan/blockbogons'), [('R4', 'wan')])
check('R4: the interface\'s own page', shown['findings'][0]['link'], '/interfaces.php?if=wan')
planted('R4: block private networks written empty is off, as OPNsense reads it',
        lambda r: setattr(r.find('interfaces/wan/blockpriv'), 'text', ''), [('R4', 'wan')])


def added_in_settings(*keys):
    def mutate(r):
        sub(node(r, 'OPNsense/ConfigAudit/general'), 'outside', ','.join(keys))
    return mutate


# An interface Settings adds - a VPN, say - is outside to every check but R4: its peers' or hosts'
# private addresses are what Block private networks would cut off.
planted('not R4: an interface added in Settings, blocking neither', added_in_settings('opt1'), [])
planted('R1: on an interface added in Settings, as on any outside one',
        lambda r: (added_in_settings('opt1')(r), rule(r, R1, interface='opt1')), [('R1', R1)])
planted('not R1: on an interface added in Settings and switched off since - OPNsense loads no rule for it',
        lambda r: (added_in_settings('opt1')(r), rule(r, R1, interface='opt1'), drop(r, 'interfaces/opt1/enable')), [])

N = '33333333-3333-4333-8333-333333333333'


def ssh_on(r):
    ssh = r.find('system/ssh')
    sub(ssh, 'enabled', 'enabled')
    sub(ssh, 'interfaces', 'lan')


shown = planted('N1: wan\'s 443 forwarded to the firewall itself',
                lambda r: forward(r, N, target='127.0.0.1', port='443'), [('N1', N)])
check('N1: the port forward, by its uuid as the search of Destination NAT', shown['findings'][0]['link'],
      '/ui/firewall/d_nat#search=' + N)
planted('N1: 2222 forwarded to the LAN address\'s SSH',
        lambda r: (ssh_on(r), forward(r, N, target='192.0.2.1', port='2222', local='22')), [('N1', N)])
planted('not N1: UDP on 443 forwarded to the firewall itself, where the web GUI takes TCP alone',
        lambda r: forward(r, N, target='127.0.0.1', port='443', protocol='udp'), [])
planted('not N1: 443 forwarded to an address of the firewall\'s where the web GUI does not listen',
        lambda r: forward(r, N, target='198.51.100.1', port='443'), [])
planted('N1: the same, the web GUI listening there',
        lambda r: (gui_on('lan', 'opt1')(r), forward(r, N, target='198.51.100.1', port='443')), [('N1', N)])
planted('not N1, and no inside host\'s SSH either (N3): 22 forwarded to an address of the firewall\'s where SSH does not listen',
        lambda r: (ssh_on(r), forward(r, N, target='198.51.100.1', port='22')), [])


planted('N2: a forward that passes without a rule',
        lambda r: forward(r, N, target='198.51.100.10', port='25', **{'pass': 'pass'}), [('N2', N)])
planted('N2: the old shape - associated-rule-id pass',
        lambda r: forward(r, N, target='198.51.100.10', port='25', **{'associated-rule-id': 'pass'}),
        [('N2', N)])
planted('not N2: Register rule', lambda r: forward(r, N, target='198.51.100.10', port='25', **{'pass': 'rule'}), [])
planted('N3: Remote Desktop of an inside host from anywhere', lambda r: forward(r, N), [('N3', N)])
planted('N3: on another outside port, still Remote Desktop inside',
        lambda r: forward(r, N, port='33389', local='3389'), [('N3', N)])
shown = planted('N3: the old shape of any source, a forward with no uuid',
                lambda r: (lambda f: (f.find('source').remove(f.find('source/network')), sub(f.find('source'), 'any', '1')))(
                    forward(r, None, port='5900')), [('N3', '#1')])
check('N3 with no uuid: Destination NAT itself, no search', shown['findings'][0]['link'], '/ui/firewall/d_nat')
planted('N3: a forward of every port, written any', lambda r: forward(r, N, port='any', local=''), [('N3', N)])
planted('not N3: the source limited', lambda r: forward(r, N, source_any=False), [])
planted('not N3: a web server', lambda r: forward(r, N, port='443'), [])
planted('not N3: switched off', lambda r: forward(r, N, disabled='1'), [])
planted('not N3: on lan', lambda r: forward(r, N, interface='lan'), [])
planted('not N3: no redirect', lambda r: forward(r, N, nordr='1'), [])


def one_to_one(r):
    found = sub(r.find('OPNsense/Firewall/Filter/onetoone'), 'rule', uuid='44444444-4444-4444-8444-444444444444')
    sub(found, 'enabled', '1')
    sub(found, 'interface', 'wan')
    sub(found, 'source_net', '198.51.100.20')
    sub(found, 'external', '203.0.113.20')


shown = planted('N4: a host mapped one-to-one on wan', one_to_one, [('N4', '44444444-4444-4444-8444-444444444444')])
check('N4: the rule, by its uuid as the search of One-to-One NAT', shown['findings'][0]['link'],
      '/ui/firewall/one_to_one#search=44444444-4444-4444-8444-444444444444')


def lan_dynamic(r):
    r.find('interfaces/lan/ipaddr').text = 'dhcp'
    sub(r.find('interfaces/lan'), 'blockpriv', '1')
    sub(r.find('interfaces/lan'), 'blockbogons', '1')


planted('M1: lan takes its address from a provider: the anti-lockout rule is on an outside interface',
        lan_dynamic, [('M1', 'lan')])


def anti_lockout_off(r):
    lan_dynamic(r)
    sub(r.find('system/webgui'), 'noantilockout')


planted('not M1: the anti-lockout rule turned off, written empty', anti_lockout_off, [])


def anti_lockout_with_the_rules(value):
    def mutate(r):
        lan_dynamic(r)
        sub(node(r, 'OPNsense/Firewall/Filter/settings/filter'), 'no_antilockout', value)
    return mutate


planted('not M1: turned off where OPNsense 27.1\'s beta keeps the switch', anti_lockout_with_the_rules('1'), [])
planted('M1: on, where OPNsense 27.1\'s beta keeps the switch', anti_lockout_with_the_rules('0'), [('M1', 'lan')])


def only_wan(r):
    drop(r, 'interfaces/lan')
    drop(r, 'interfaces/opt1')
    r.find('system/webgui/interfaces').text = 'wan'


planted('M1: wan the only interface besides loopback', only_wan, [('M1', 'wan')])
planted('M2: the web GUI over HTTP', lambda r: setattr(r.find('system/webgui/protocol'), 'text', 'http'),
        [('M2', '')])
planted('M2 and R2: no protocol written - OPNsense serves plain HTTP, on 80',
        wide('(self)', '80', lambda r: drop(r, 'system/webgui/protocol')), [('M2', ''), ('R2', R2)])
planted('M3: the web GUI on every interface', lambda r: drop(r, 'system/webgui/interfaces'), [('M3', '')])
planted('M4: the DNS rebind check off', lambda r: sub(r.find('system/webgui'), 'nodnsrebindcheck', '1'), [('M4', '')])
planted('M4: HTTP_REFERER enforcement off', lambda r: sub(r.find('system/webgui'), 'nohttpreferercheck', '1'),
        [('M4', '')])
planted('M5: SSH lets root log in', lambda r: (ssh_on(r), sub(r.find('system/ssh'), 'permitrootlogin', '1')),
        [('M5', '')])


def passwords_over_ssh(r):
    ssh_on(r)
    sub(r.find('system/ssh'), 'passwordauth', '1')
    sub(r.find('system/user'), 'authorizedkeys', b64(typed_line('ssh-ed25519')))


planted('M6: SSH takes passwords (root has a key)', passwords_over_ssh, [('M6', '')])
planted('M7: SSH on every interface', lambda r: (ssh_on(r), drop(r, 'system/ssh/interfaces')), [('M7', '')])
planted('M8: the console menu without its password', lambda r: drop(r, 'system/disableconsolemenu'), [('M8', '')])
planted('not M5, M6, M7: SSH off with root and passwords set',
        lambda r: (sub(r.find('system/ssh'), 'permitrootlogin', '1'), sub(r.find('system/ssh'), 'passwordauth', '1')), [])

if PHP:
    factory = bcrypt_of_factory()
    planted('U1: root\'s password the factory one, made again with a new salt',
            lambda r: setattr(r.find('system/user/password'), 'text', factory), [('U1', 'root')])
    planted('U1: a disabled user with it too',
            lambda r: user(r, 'old-admin', '2000', password=factory, disabled='1'), [('U1', 'old-admin')])
    # as OPNsense makes one since 26.7.5: PHP's own cost
    argon2id = hash_of_factory('PASSWORD_ARGON2ID')
    check('a hash as OPNsense 26.7.5 and later makes it', argon2id[:10], '$argon2id$')
    planted('U1, and no U2: the factory password in an Argon2id hash',
            lambda r: setattr(r.find('system/user/password'), 'text', argon2id), [('U1', 'root')])
planted('not U2: Argon2id, as OPNsense makes a hash since 26.7.5',
        lambda r: user(r, 'u-argon', '2024', password='$argon2id$v=19$m=65536,t=4,p=1$' + 'm' * 21 + 'g$' + 'm' * 42 + 'k'), [])
planted('U2: an MD5 crypt hash', lambda r: user(r, 'u-md5', '2001', password='$1$madeup$madeupmadeupmadeupmade'),
        [('U2', 'u-md5')])
planted('not U2: SHA-512 crypt', lambda r: user(r, 'u-sha', '2002', password='$6$madeup$' + 'm' * 86), [])
planted('U3: no password policy', lambda r: drop(r, 'system/webgui/enable_password_policy_constraints'),
        [('U3', '')])
planted('U3: the policy on, with no length', lambda r: drop(r, 'system/webgui/password_policy_length'), [('U3', '')])
planted('U4: root without a TOTP seed', lambda r: drop(r, 'system/user/otp_seed'), [('U4', 'root')])
planted('U4: the web GUI logging in through the Local Database alone',
        lambda r: setattr(r.find('system/webgui/authmode'), 'text', 'Local Database'), [('U4', 'root')])


# OPNsense tries the servers of the list in its order and takes the first that accepts the login
# (AuthenticationFactory::authenticate()): one beside a TOTP server that asks no code lets a
# password alone in.
def login_through(servers, extra=()):
    def mutate(r):
        for name, kind in extra:
            server = sub(r.find('system'), 'authserver')
            sub(server, 'refid', 'fixture%s' % kind.replace('-', ''))
            sub(server, 'type', kind)
            sub(server, 'name', name)
        r.find('system/webgui/authmode').text = servers
    return mutate


for servers in ('Local Database,TOTP', 'TOTP,Local Database'):
    planted('U4: %s - a password alone logs in through the Local Database' % servers, login_through(servers),
            [('U4', 'root')])
planted('U4: an LDAP server beside TOTP', login_through('TOTP,Directory', [('Directory', 'ldap')]), [('U4', 'root')])
planted('not U4: an LDAP server with TOTP (ldap-totp) alone',
        login_through('Directory OTP', [('Directory OTP', 'ldap-totp')]), [])
planted('not U4: TOTP and LDAP with TOTP, every one asking a code',
        login_through('TOTP,Directory OTP', [('Directory OTP', 'ldap-totp')]), [])
planted('not U4: a name in the list that is no server, skipped as OPNsense skips it', login_through('TOTP,Gone'), [])
planted('U4: no name in the list a server: no TOTP server to log in through', login_through('Gone'), [('U4', 'root')])


def second_admin(r):
    group = r.find('system/group')
    group.find('member').text = '0,2003'
    user(r, 'admin2', '2003', otp_seed='FIXTUREFIXTUREFJ')
    user(r, 'admin3', '2004', priv='page-all')
    user(r, 'admin4', '2005', priv='page-all', expires='01/31/2001')
    user(r, 'viewer', '2006', priv='page-dashboard-all')


planted('U4: a member of admins with a seed passes; one with page-all of its own, without, is found; an expired '
        'one and one who is no administrator are not', second_admin, [('U4', 'admin3')])


# SSH lets in the group wheel alone - root, and the administrators OPNsense made an account for, those
# with a shell - and takes their password through the web GUI's list of servers (the System service).
def ssh_passwords(servers='Local Database', root=False, *users):
    def mutate(r):
        ssh_on(r)
        sub(r.find('system/ssh'), 'passwordauth', '1')
        if root:
            sub(r.find('system/ssh'), 'permitrootlogin', '1')
        r.find('system/webgui/authmode').text = servers
        for fields in users:
            user(r, **fields)
    return mutate


planted('U5: root with no key, SSH taking root and passwords, and the Local Database in the list',
        ssh_passwords(root=True), [('M5', ''), ('M6', ''), ('U4', 'root'), ('U5', 'root')])
planted('not U5: root while SSH lets no root in', ssh_passwords(), [('M6', ''), ('U4', 'root')])
planted('not U5: TOTP alone in the list: a password over SSH asks for the code too', ssh_passwords('TOTP', True),
        [('M5', ''), ('M6', '')])
planted('U5: an administrator by a page-all of their own, with a shell and no key',
        ssh_passwords('Local Database', False, {'name': 'admin5', 'uid': '2020', 'priv': 'page-all', 'shell': '/bin/sh'}),
        [('M6', ''), ('U4', 'root'), ('U4', 'admin5'), ('U5', 'admin5')])
planted('not U5: an administrator with no shell - OPNsense makes no account for sshd',
        ssh_passwords('Local Database', False, {'name': 'admin6', 'uid': '2021', 'priv': 'page-all'}),
        [('M6', ''), ('U4', 'root'), ('U4', 'admin6')])
planted('not U5: a user with a shell who is no administrator - not in wheel',
        ssh_passwords('Local Database', False, {'name': 'viewer2', 'uid': '2022', 'priv': 'page-dashboard-all',
                                               'shell': '/bin/sh'}),
        [('M6', ''), ('U4', 'root')])
planted('not U4, not U5: the old groupname of admins, no member of it, is no administrator',
        ssh_passwords('Local Database', False, {'name': 'formerly', 'uid': '2023', 'groupname': 'admins',
                                               'shell': '/bin/sh'}),
        [('M6', ''), ('U4', 'root')])


def ssh_group_elsewhere(r):
    ssh_passwords(root=True)(r)
    r.find('system/ssh/group').text = 'operators'


planted('U5: system/ssh/group is read by nothing - another group there changes nothing', ssh_group_elsewhere,
        [('M5', ''), ('M6', ''), ('U4', 'root'), ('U5', 'root')])
planted('U6: a 1024-bit RSA key', lambda r: user(r, 'u-rsa', '2007', authorizedkeys=b64(rsa_line(1024))),
        [('U6', 'u-rsa')])
planted('U6: a DSA key, after an Ed25519 one',
        lambda r: user(r, 'u-dsa', '2008', authorizedkeys=b64(typed_line('ssh-ed25519') + '\n' + typed_line('ssh-dss'))),
        [('U6', 'u-dsa')])
planted('U6: a weak key behind options, and kept as plain text',
        lambda r: user(r, 'u-opt', '2009', authorizedkeys='from="192.0.2.0/24" ' + rsa_line(1024)), [('U6', 'u-opt')])
planted('not U6: RSA of 2048 and 3072 bits, Ed25519, ECDSA',
        lambda r: user(r, 'u-ok', '2010', authorizedkeys=b64('\n'.join([rsa_line(2048), rsa_line(3072),
                                                                          typed_line('ssh-ed25519'),
                                                                          typed_line('ecdsa-sha2-nistp256')]))), [])
planted('U7: a password changed 400 days ago',
        lambda r: user(r, 'u-old', '2011', pwd_changed_at='%.4f' % (NOW - 400 * 86400)), [('U7', 'u-old')])
planted('not U7: 100 days ago, or never recorded',
        lambda r: (user(r, 'u-new', '2012', pwd_changed_at='%.4f' % (NOW - 100 * 86400)), user(r, 'u-none', '2013')), [])


def age_thirty(r):
    general = node(r, 'OPNsense/ConfigAudit/general')
    sub(general, 'password_age', '30')
    user(r, 'u-new', '2012', pwd_changed_at='%.4f' % (NOW - 100 * 86400))


planted('U7: 100 days ago, with Settings\' age at 30', age_thirty, [('U7', 'u-new')])


def api(r):
    root_user = r.find('system/user')
    sub(root_user, 'apikeys', 'madeupkeymadeupkey|$6$madeup$secretsecretsecret')
    keys = sub(user(r, 'u-gone', '2014', disabled='1'), 'apikeys')
    item = sub(keys, 'item')
    sub(item, 'key', 'madeupkey2madeupkey2')
    sub(item, 'secret', '$6$madeup$secretsecretsecret2')
    user(r, 'u-api', '2015', apikeys='madeupkey3madeupkey3|$6$madeup$secret3')


planted('U8: API keys of root and of a disabled user, in either shape; an active user\'s left alone', api,
        [('U8', 'root'), ('U8', 'u-gone')])

# --- the XGS group ----------------------------------------------------------------------------------

STUB = os.path.join(TMP, 'configctl')
ANSWER = os.path.join(TMP, 'xgs-status.json')
with open(STUB, 'w', encoding='utf-8') as handle:
    handle.write('#!/bin/sh\n[ "$*" = "xgs status" ] || exit 1\ncat "%s"\n' % ANSWER)
os.chmod(STUB, 0o755)
audit.CONFIGCTL = STUB
planted('no XGS group without os-xgs-npu: count_to_pf 0 is not read',
        lambda r: sub(node(r, 'OPNsense/XGS/general'), 'count_to_pf', '0'), [])
os.makedirs(os.path.dirname(audit.XGS_MODEL))
open(audit.XGS_MODEL, 'w').close()
for value, want, note in ((True, [('X1', '')], []), (False, [], [])):
    with open(ANSWER, 'w', encoding='utf-8') as handle:
        json.dump({'present': True, 'intrusion_detection': {'on': True, 'uninspected': value, 'interfaces': ['WAN']}},
                  handle)
    shown = planted('X1: os-xgs-npu says the Intrusion Detection is %sinspecting all' % ('not ' if value else ''),
                    lambda r: None, want)
    check('X1: os-xgs-npu there, nothing left unasked', (shown['xgs'], shown['notes']), (True, note))
with open(ANSWER, 'w', encoding='utf-8') as handle:
    handle.write('Execute error\n')
shown = planted('X1: no answer from os-xgs-npu: nothing found', lambda r: None, [])
check('X1: no answer: said', shown['notes'], [{'code': 'xgs_status'}])
with open(ANSWER, 'w', encoding='utf-8') as handle:
    json.dump({'intrusion_detection': {'uninspected': False}}, handle)
planted('X2: count_to_pf off', lambda r: sub(node(r, 'OPNsense/XGS/general'), 'count_to_pf', '0'), [('X2', '')])
planted('not X2: count_to_pf on', lambda r: sub(node(r, 'OPNsense/XGS/general'), 'count_to_pf', '1'), [])
os.remove(audit.XGS_MODEL)

# --- which interfaces face outside ------------------------------------------------------------------


def outside_of(changes, added=()):
    tree = fixture()
    r = tree.getroot()
    for key, fields in changes.items():
        node(r, 'interfaces/' + key)
        for tag, value in fields.items():
            if value is None:
                drop(r, 'interfaces/%s/%s' % (key, tag))
            else:
                node(r, 'interfaces/%s/%s' % (key, tag)).text = value
    if added:
        sub(node(r, 'OPNsense/ConfigAudit/general'), 'outside', ','.join(added))
    conf = audit.settings(r, CHECKS)
    return sorted(audit.Context(r, conf).outside, key=audit.natural)


check('outside: every provider type of IPv4 and IPv6',
      outside_of({'opt%d' % i: {'enable': '1', 'ipaddr': t4, 'ipaddrv6': t6}
                  for i, (t4, t6) in enumerate((('ppp', ''), ('pppoe', ''), ('pptp', ''), ('l2tp', ''),
                                                 ('', 'slaac'), ('', 'pppoev6'), ('', '6rd'), ('', '6to4')), 2)}),
      ['opt%d' % i for i in range(2, 10)] + ['wan'])
check('outside: a gateway set; "none" is none',
      outside_of({'opt2': {'enable': '1', 'ipaddr': '203.0.113.2', 'gateway': 'UPLINK2'},
                  'opt3': {'enable': '1', 'ipaddr': '203.0.113.3', 'gateway': 'none'},
                  'opt4': {'enable': '1', 'ipaddrv6': '2001:db8:4::1', 'gatewayv6': 'UPLINK6'}}),
      ['opt2', 'opt4', 'wan'])
check('outside: track6, idassoc6 and linklocal are a LAN\'s; a disabled interface faces nothing',
      outside_of({'opt2': {'enable': '1', 'ipaddrv6': 'track6'}, 'opt3': {'enable': '1', 'ipaddrv6': 'linklocal'},
                  'wan': {'enable': None}}), [])
check('outside: an interface the owner adds in Settings; one that does not exist is left out, and one switched off',
      (outside_of({}, added=('opt1', 'opt9')), outside_of({'opt1': {'enable': None}}, added=('opt1', 'opt9'))),
      (['opt1', 'wan'], ['wan']))


def outside_by_gateway(*rows, wan=None, at='OPNsense/Gateways', older=()):
    """Which interfaces face outside, wan with a fixed address and no gateway on itself, and these gateways -
    (interface, the fields set) - in System: Gateways: Configuration, or in the list of an older release."""
    tree = fixture()
    r = tree.getroot()
    for tag, value in dict({'ipaddr': '203.0.113.2', 'ipaddrv6': None}, **(wan or {})).items():
        drop(r, 'interfaces/wan/' + tag)
        if value is not None:
            sub(r.find('interfaces/wan'), tag, value)
    for where, gateways in ((at, rows), ('gateways', older)):
        for interface, fields in gateways:
            row = sub(node(r, where), 'gateway_item')
            for tag, value in dict({'name': interface.upper() + '_GW', 'interface': interface, 'ipprotocol': 'inet',
                                    'gateway': '203.0.113.1'}, **fields).items():
                sub(row, tag, value)
    return sorted(audit.Context(r, audit.settings(r, CHECKS)).outside, key=audit.natural)


UPSTREAM = {'disabled': '0', 'defaultgw': '1'}
check('outside: a fixed address whose gateway is in System: Gateways, marked upstream - as the setup wizard writes it',
      outside_by_gateway(('wan', UPSTREAM)), ['wan'])
check('outside: not by a gateway without the mark (a router behind the interface), a disabled one, none, or one of an '
      'interface switched off',
      [outside_by_gateway(('wan', {'disabled': '0', 'defaultgw': '0'})), outside_by_gateway(('wan', {'disabled': '0'})),
       outside_by_gateway(('wan', {'disabled': '1', 'defaultgw': '1'})), outside_by_gateway(),
       outside_by_gateway(('wan', UPSTREAM), wan={'enable': None})], [[], [], [], [], []])
check('outside: the list of an older release, read where there is none of today\'s and not beside one',
      [outside_by_gateway(older=[('wan', {'defaultgw': '1'})]),
       outside_by_gateway(('opt1', {'disabled': '0', 'defaultgw': '0'}), older=[('wan', {'defaultgw': '1'})])],
      [['wan'], []])


def upstream_gateway(r, interface, router):
    row = sub(node(r, 'OPNsense/Gateways'), 'gateway_item', uuid='88888888-8888-4888-8888-888888888888')
    for tag, value in (('disabled', '0'), ('name', interface.upper() + '_GW'), ('interface', interface),
                       ('ipprotocol', 'inet'), ('gateway', router), ('defaultgw', '1')):
        sub(row, tag, value)


def wizard_wan(r):
    wan = r.find('interfaces/wan')
    wan.find('ipaddr').text = '203.0.113.2'
    sub(wan, 'subnet', '24')
    drop(r, 'interfaces/wan/ipaddrv6')
    upstream_gateway(r, 'wan', '203.0.113.1')


planted('R1 and R4: on a wan with a fixed address, its gateway written by the setup wizard',
        lambda r: (wizard_wan(r), rule(r, R1), drop(r, 'interfaces/wan/blockpriv')), [('R1', R1), ('R4', 'wan')])
planted('M1 and R4: a firewall behind another router, its upstream gateway on lan (README, Limits)',
        lambda r: upstream_gateway(r, 'lan', '192.0.2.254'), [('M1', 'lan'), ('R4', 'lan')])

# --- smaller parts ----------------------------------------------------------------------------------

check('ports: numbers, ranges both ways, names, an alias, a part not understood',
      audit.port_ranges('22,1000-2000,3000:2999,https,WebPorts,nonsense', {'WebPorts': ['80', '8443']}),
      [(22, 22), (1000, 2000), (2999, 3000), (443, 443), (80, 80), (8443, 8443), None])
check('ports: any, and 1 to 65535 however written, are every port; an end written any is 1 or 65535',
      [audit.port_ranges(spec, {}) for spec in ('any', 'ANY', '1-65535', '0:65535', '80:any', 'any-1023', '22,any')],
      [[], [], [], [], [(80, 65535)], [(1, 1023)], []])
check('ports: an empty field takes every port; one not understood takes none',
      (audit.covers([], [(22, 22)]), audit.covers([None], [(22, 22)]), audit.covers([(20, 25)], [(22, 22)])),
      (True, False, True))
check('the natural order of OPNsense\'s natsort', sorted(['wan', 'opt10', 'opt2', 'lan', 'opt1'], key=audit.natural),
      ['lan', 'opt1', 'opt2', 'opt10', 'wan'])
for bits in (1024, 2048, 3072, 4096):
    blob = base64.b64decode(rsa_line(bits).split()[1])
    check('an RSA key of %d bits read as %d' % (bits, bits), audit.rsa_bits(blob), bits)
check('an expiry day still valid that day, not the day after',
      (audit.expired(time.strftime('%m/%d/%Y', time.localtime(NOW)), NOW),
       audit.expired(time.strftime('%m/%d/%Y', time.localtime(NOW - 3 * 86400)), NOW), audit.expired('', NOW),
       audit.expired('not a date', NOW)), (False, True, False, False))

# --- the factory password through PHP ---------------------------------------------------------------

if PHP:
    hashes = [bcrypt_of_factory(), '$2y$11$madeupmadeupmadeupmadeOmadeupmadeupmadeupmadeupXYZ', 'not a hash']
    check('pwcheck.php: factory, not, not - one answer a hash, in order', audit.factory_passwords(hashes, 60),
          [True, False, False])
    done = subprocess.run([PHP, audit.PWCHECK], input=hashes[0] + '\n', capture_output=True, text=True)
    check('pwcheck.php says "factory" and nothing else - not the hash', (done.stdout, done.stderr), ('factory\n', ''))
kept = audit.PHP
audit.PHP = os.path.join(TMP, 'no-php')
shown = planted('PHP missing: the rest checked', lambda r: drop(r, 'system/disableconsolemenu'), [('M8', '')])
check('PHP missing: the factory password not checked, said', shown['notes'], [{'code': 'php'}])
failing = os.path.join(TMP, 'php-failing')
with open(failing, 'w', encoding='utf-8') as handle:
    handle.write('#!/bin/sh\necho factory\nexit 1\n')
os.chmod(failing, 0o755)
audit.PHP = failing
shown = planted('PHP failing: nothing taken from it', lambda r: None, [])
check('PHP failing: said', shown['notes'], [{'code': 'php'}])
CHECKS_SMALL = copy.deepcopy(CHECKS)
kept_loader = audit.load_checks
CHECKS_SMALL['thresholds'].update(verify_max_users=1, verify_seconds=2)
audit.load_checks = lambda path=None: CHECKS_SMALL
shown = planted('PHP failing, more users than the limit', lambda r: user(r, 'u-late', '2016'), [])
check('PHP failing, more users than the limit: not that the first were checked', shown['notes'], [{'code': 'php'}])
# The time over in the middle: an answer for the first two, a third cut short, and none for the last.
CHECKS_SMALL['thresholds']['verify_max_users'] = 400


def php_that(name, *lines):
    path = os.path.join(TMP, name)
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(('#!/bin/sh',) + lines) + '\n')
    os.chmod(path, 0o755)
    return path


def four_users(r):
    for at in range(3):
        user(r, 'u-%d' % at, '203%d' % at)


audit.PHP = php_that('php-slow', 'echo factory', 'echo not', 'printf fac', 'exec sleep 60')
shown = planted('PHP slower than the time it has: what it answered by then taken', four_users, [('U1', 'root')])
check('PHP slower than the time it has: how many were checked said', shown['notes'], [{'code': 'verify_limit', 'count': 2}])
audit.PHP = php_that('php-short', 'echo factory')
shown = planted('PHP done before its time with an answer for one of the four', four_users, [])
check('PHP done before its time with an answer for one of the four: not taken for the first ones checked', shown['notes'],
      [{'code': 'php'}])
audit.PHP = php_that('php-silent', 'exec sleep 60')
shown = planted('PHP answering nothing in the time it has', four_users, [])
check('PHP answering nothing in the time it has: said', shown['notes'], [{'code': 'php'}])
audit.PHP = kept
if PHP:
    # PHP itself: the first hash's answer is there while it is at the second, one so costly that it takes minutes
    costly = '$argon2id$v=19$m=65536,t=4000,p=1$' + 'm' * 21 + 'g$' + 'm' * 42 + 'k'
    check('pwcheck.php: an answer is out as soon as it is known', audit.factory_passwords([factory, costly], 5), [True])
    CHECKS_SMALL['thresholds'].update(verify_max_users=1, verify_seconds=CHECKS['thresholds']['verify_seconds'])
    late = bcrypt_of_factory()
    shown = planted('more users than the limit: the first asked, the rest said',
                    lambda r: user(r, 'u-late', '2016', password=late), [])
    check('more users than the limit: said', shown['notes'], [{'code': 'verify_limit', 'count': 1}])
audit.load_checks = kept_loader

# --- checks.json --------------------------------------------------------------------------------------

ids = [c['id'] for c in CHECKS['checks']]
check('checks.json: 26 checks, in five groups', (len(ids), len(set(ids)), sorted(CHECKS['groups'])),
      (26, 26, ['admin', 'nat', 'rules', 'users', 'xgs']))
check('checks.json: weights high 15, medium 5, low 1, info 0', CHECKS['weights'],
      {'high': 15, 'medium': 5, 'low': 1, 'info': 0})
bad = [c['id'] for c in CHECKS['checks']
       if c['group'] not in CHECKS['groups'] or c['severity'] not in CHECKS['weights']
       or not c['link'].startswith('/') or (c['link_ref'] and '{ref}' not in c['link_ref'])
       or not c['title'] or not c['advice'] or '\n' in c['title'] + c['advice'] or not c.get('enabled', True)]
check('checks.json: each check in a group, weighed, linked, its texts on one line, on', bad, [])
check('checks.json: R1\'s advice claims no more than R1 finds - every port, not every protocol (TCP alone '
      'with no port is R1 too)', ('every port' in CHECKS['by_id']['R1']['advice'],
                                  'protocol' in CHECKS['by_id']['R1']['advice']), (True, False))
check('checks.json: a link of OPNsense\'s own pages for each', sorted({c['link'] for c in CHECKS['checks']}),
      sorted(['/ui/firewall/filter', '/ui/firewall/migration', '/interfaces.php', '/ui/firewall/d_nat',
              '/ui/firewall/one_to_one', '/system_advanced_firewall.php', '/system_advanced_admin.php',
              '/ui/auth/user', '/system_authservers.php', '/ui/xgs/settings']))
check('a link takes a uuid or a key, never a position or anything else',
      [audit.link(CHECKS['by_id']['R1'], ref) for ref in (R1, '#3', 'a"b')] +
      [audit.link(CHECKS['by_id']['M1'], 'lan')],
      ['/ui/firewall/filter#search=' + R1, '/ui/firewall/filter', '/ui/firewall/filter', '/system_advanced_firewall.php'])

# --- the score, accepted findings, the state and the notice ---------------------------------------------


def faulty(accept=(), nightly=None, extra=None):
    tree = fixture()
    r = tree.getroot()
    rule(r, R1)                                                    # high
    drop(r, 'system/webgui/interfaces')                            # M3, low
    drop(r, 'system/user/otp_seed')                                # U4, medium
    if extra:
        extra(r)
    base = node(r, 'OPNsense/ConfigAudit')
    if nightly is not None:
        sub(node(r, 'OPNsense/ConfigAudit/general'), 'nightly', nightly)
    for check_id, ref in accept:
        row = sub(node(base, 'accepted'), 'finding', uuid='a0000000-0000-4000-8000-%012d' % len(ref))
        sub(row, 'check', check_id)
        sub(row, 'ref', ref)
        sub(row, 'description', 'kept on purpose')
    return tree


shown = audit.run(write(faulty()), keep=False)
check('the score: 100 less 15, 5 and 1', (shown['score'], shown['counts'], shown['accepted']),
      (79, {'high': 1, 'medium': 1, 'low': 1, 'info': 0}, 0))
check('the findings: high first, then medium, then low', [f['check'] for f in shown['findings']], ['R1', 'U4', 'M3'])
shown = audit.run(write(faulty(accept=[('R1', R1)])), keep=False)
check('R1 accepted: out of the score, shown last, marked',
      (shown['score'], shown['counts']['high'], shown['accepted'], [(f['check'], f['accepted']) for f in shown['findings']]),
      (94, 0, 1, [('U4', False), ('M3', False), ('R1', True)]))
shown = audit.run(write(faulty(extra=lambda r: [rule(r, '9%07d-0000-4000-8000-000000000000' % i) for i in range(8)])),
                  keep=False)
check('the score never under 0', shown['score'], 0)

path = write(faulty(), 'live.xml')
before = (open(path, 'rb').read(), os.stat(path).st_mtime_ns)
Recorder.lines = []
first = audit.run(path)
check('run: the configuration file not changed - not a byte, not its time', (open(path, 'rb').read(),
      os.stat(path).st_mtime_ns), before)
check('run: no file left beside the configuration', sorted(os.listdir(TMP)).count('live.xml.lock'), 0)
check('run: kept, 0640 in a 0750 directory', (stat.S_IMODE(os.stat(audit.state('last.json')).st_mode),
                                              stat.S_IMODE(os.stat(audit.STATE).st_mode)), (0o640, 0o750))
notice = audit.read_json('notice.json')
check('run, the first: its high finding raised in the notice\'s file', (notice['unseen'], notice['pending']),
      (1, ['R1:' + R1]))
check('last: the same result', {k: v for k, v in audit.last(path).items() if k != 'nightly'},
      {k: v for k, v in first.items() if k != 'nightly'})
check('seen: the notice cleared', (audit.seen(path), audit.read_json('notice.json')['unseen']), ({'status': 'ok'}, 0))
audit.run(path)
check('run again, nothing new: no notice', audit.read_json('notice.json')['unseen'], 0)
write(faulty(extra=lambda r: rule(r, R2, protocol='TCP', destination_net='(self)', destination_port='443')), 'live.xml')
audit.run(path)
check('run, a new high finding: raised, the old one not again', audit.read_json('notice.json')['pending'],
      ['R2:' + R2])
write(faulty(accept=[('R2', R2)], extra=lambda r: rule(r, R2, protocol='TCP', destination_net='(self)',
                                                       destination_port='443')), 'live.xml')
shown = audit.last(path)
check('last, R2 accepted in Settings since: out of the notice and of the score',
      (audit.read_json('notice.json')['unseen'], shown['score'], shown['accepted']), (0, 79, 1))
write(fixture(), 'live.xml')
audit.run(path)
write(faulty(), 'live.xml')
audit.run(path)
check('a high finding fixed, then back: raised again', audit.read_json('notice.json')['pending'], ['R1:' + R1])
everything = ' '.join(Recorder.lines)
check('the system log: one line a run, counts only',
      (len(Recorder.lines), all(m.startswith('Configuration Audit: score ') for m in Recorder.lines),
       'root' in everything, R1 in everything, 'wan' in everything), (5, True, False, False, False))
# OPNsense 26.7.9's syslog-ng program filters (its syslog-ng.conf.d, plain names): a program name holding
# one of them is filed in that log - "configaudit" went to the Audit log.
FILTERS = ('acme.sh', 'api', 'audit', 'bgpd', 'captiveportal', 'charon', 'config', 'configd.py', 'dhcrelay',
           'dnsmasq', 'dpinger', 'filterlog', 'firewall', 'hostwatch', 'kea', 'kernel', 'lighttpd', 'monit',
           'ntp', 'olsrd', 'openvpn', 'ospfd', 'pkg', 'routed', 'suricata', 'unbound', 'wireguard', 'xgs',
           'zebra', 'npu', 'octep')
check('the system log: under a program name no OPNsense log filter takes',
      (set(Recorder.names), [f for f in FILTERS if f in audit.LOG_NAME]), ({audit.LOG_NAME}, []))
write(faulty(nightly='0'), 'live.xml')
kept_last = open(audit.state('last.json'), 'rb').read()
check('the nightly run, turned off in Settings: skipped, nothing kept', (audit.run(path, nightly=True),
      open(audit.state('last.json'), 'rb').read() == kept_last), ({'status': 'skipped', 'nightly': False}, True))
write(faulty(nightly='1'), 'live.xml')
check('the nightly run, on: run, and said so', audit.run(path, nightly=True)['trigger'], 'nightly')

# A page's reading and a run at the same moment: the run keeps a result with a new high finding just
# after the reading has looked at last.json. The reading must take the run's result, not drop its notice.
write(fixture(), 'live.xml')
audit.run(path)
audit.seen(path)
write(faulty(), 'live.xml')
kept_read = audit.read_json
injected = []


def read_then_run(name):
    found = kept_read(name)
    if name == 'last.json' and not injected:
        injected.append(True)
        audit.run(path)
    return found


audit.read_json = read_then_run
try:
    shown = audit.last(path)
finally:
    audit.read_json = kept_read
notice = audit.read_json('notice.json')
check('a run kept while a reading looked at last.json: the reading shows it, and its new high finding stays raised',
      (bool(injected), [f['check'] for f in shown['findings']], notice['pending'], notice['unseen']),
      (True, ['R1', 'U4', 'M3'], ['R1:' + R1], 1))

# Runs follow one another: one asked while another is going waits for it, then reads config.xml itself.
going = open(audit.state('run.lock'), 'a')
fcntl.flock(going.fileno(), fcntl.LOCK_EX)
write(faulty(extra=lambda r: rule(r, R2, protocol='TCP', destination_net='(self)', destination_port='443')), 'live.xml')
answers = []
waiting = threading.Thread(target=lambda: answers.append(audit.run(path)), daemon=True)
waiting.start()
waiting.join(1.5)
still = (waiting.is_alive(), list(answers), 'R2' in json.dumps(audit.read_json('last.json')))
fcntl.flock(going.fileno(), fcntl.LOCK_UN)
going.close()
waiting.join(60)
check('a run asked while another is going: waits for it, then runs on the configuration as it is then',
      (still, not waiting.is_alive(), [f['check'] for f in answers[0]['findings']] if answers else None),
      ((True, [], False), True, ['R1', 'R2', 'U4', 'M3']))

# --- nothing secret, anywhere -----------------------------------------------------------------------

tree = faulty()
r = tree.getroot()
secret_user = user(r, 'u-secret', '2017', password='$6$madeup$' + 's' * 86,
                   authorizedkeys=b64(rsa_line(1024, 'comment-of-a-key')), apikeys='keyofsecretuser|$6$madeup$apisecret',
                   otp_seed='SEEDSEEDSEEDSEED', pwd_changed_at='%.4f' % (NOW - 900 * 86400), disabled='1')
forward(r, N, target='127.0.0.1', port='443')
forward(r, None, target='198.51.100.77', port='3389')
write(tree, 'live.xml')
shown = audit.run(path)
said = json.dumps(shown) + open(audit.state('last.json'), encoding='utf-8').read() + \
    open(audit.state('notice.json'), encoding='utf-8').read() + ' '.join(Recorder.lines)
values = [n.text for n in r.iter() if n.tag in ('password', 'authorizedkeys', 'apikeys', 'otp_seed', 'secret',
                                                'key', 'description', 'descr', 'ipaddr', 'ipaddrv6', 'target',
                                                'content', 'source_net', 'destination_net', 'external')
          and n.text and n.text.strip() and n.text not in ('dhcp', 'dhcp6', 'idassoc6', 'any', 'wanip', 'lan')]
leaks = sorted({v for v in values if v in said})
check('nothing the configuration holds as a secret, a description or an address is in the answer, the result, '
      'the notice or the log (%d values looked for)' % len(values), leaks, [])
markers = [m for m in ('$argon2', '$2y$', '$2b$', '$6$', '$1$', 'ssh-rsa', 'ssh-dss', 'ssh-ed25519', '|', 'AAAA')
           if m in said]
check('no hash, key, or API key\'s bar in any of it', markers, [])
check('the planted faults of that configuration found, by name and uuid',
      sorted((f['check'], f['ref']) for f in shown['findings']),
      sorted([('R1', R1), ('M3', ''), ('U4', 'root'), ('U6', 'u-secret'), ('U7', 'u-secret'), ('U8', 'u-secret'),
              ('N1', N), ('N3', '#2')]))

# --- the command line -------------------------------------------------------------------------------


def command(*args):
    done = subprocess.run([sys.executable, SCRIPT] + list(args), capture_output=True, text=True, timeout=120)
    return done.returncode, json.loads(done.stdout)


check('run --config on a file that is not there: an error said, exit 0',
      command('run', '--config', os.path.join(TMP, 'missing.xml')), (0, {'status': 'error', 'error': 'config'}))
with open(os.path.join(TMP, 'broken.xml'), 'w', encoding='utf-8') as handle:
    handle.write('<opnsense><system>')
check('run --config on a configuration cut short: an error said, exit 0',
      command('run', '--config', os.path.join(TMP, 'broken.xml')), (0, {'status': 'error', 'error': 'config'}))
rc, out = command('run', '--config', write(faulty(), 'copy.xml'))
check('run --config on a copy, from the command line: its findings, exit 0', (rc, out.get('status'), out.get('score')),
      (0, 'ok', 79))
# The same command in this process, its state pointed at a directory not made yet: a run on a copy
# keeps nothing, so the directory must still not be there after it, and nothing is logged.
kept_state, audit.STATE = audit.STATE, os.path.join(TMP, 'copy-state')
logged = len(Recorder.lines)
said = io.StringIO()
with contextlib.redirect_stdout(said):
    rc = audit.main(['audit.py', 'run', '--config', os.path.join(TMP, 'copy.xml')])
check('run --config on a copy: its findings said, nothing kept - no state made - and nothing logged',
      (rc, json.loads(said.getvalue())['score'], os.path.exists(audit.STATE), len(Recorder.lines) - logged),
      (0, 79, False, 0))
audit.STATE = kept_state
check('an unknown command: said, exit 0', command('frobnicate'), (0, {'status': 'error', 'error': 'usage'}))
audit.STATE = os.path.join(TMP, 'empty-state')
check('last before any run: none, nothing made', (audit.last(path)['status'], os.path.exists(audit.STATE)),
      ('none', False))

timed = []
for _ in range(5):
    started = time.monotonic()
    audit.run(FIXTURE, keep=False)
    timed.append(time.monotonic() - started)
print('     the clean configuration audited five times: %.3f s at most, PHP\'s bcrypt included' % max(timed))
shutil.rmtree(TMP)
print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
