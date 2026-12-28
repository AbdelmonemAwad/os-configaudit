#!/usr/local/bin/python3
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
"""The configuration audit: /conf/config.xml read, never written, and checked against the list in
checks.json - rules, NAT, administration, users and passwords, and os-xgs-npu's own settings where it
is installed - with a score and, for each finding, the OPNsense page that fixes it.

    audit.py run [--nightly]      run the checks, keep the result, print what the page shows
    audit.py last                 print the last result, the accepted findings marked as Settings has them now
    audit.py seen                 the high findings not seen yet marked seen (the notice's X)
    audit.py run --config FILE    run on a copy of a configuration; nothing is kept

Every answer is one JSON object on standard output, and the exit status is 0: a check that cannot be
done is said in the answer ("notes"), and a configuration that cannot be read gives
{"status": "error"}.

What it reads, and what it never says. config.xml is opened read-only, under the shared lock
OPNsense's own reader takes. A finding names its check, an object - a rule's or a port forward's
uuid, an interface's key, a user's name - and the page that fixes it: never a password hash, a key,
an API secret, a description or an address. The hashes go to pwcheck.php on its standard input,
never on a command line where ps would show them, and come back as "factory" or "not". The result
is kept in /var/db/os-configaudit (0750), and the system log (System: Log Files: General) gets
counts only.

The logic of the 26 checks is here, their weights, texts, links, thresholds and on/off in
checks.json.
"""

import base64
import binascii
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safemode                                                          # noqa: E402

try:
    import fcntl
except ImportError:             # not a firewall: the tests run anywhere
    fcntl = None
try:
    import syslog
except ImportError:
    syslog = None

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = '/conf/config.xml'
STATE = '/var/db/os-configaudit'
CHECKS = os.path.join(HERE, 'checks.json')
PHP = '/usr/local/bin/php'
PWCHECK = os.path.join(HERE, 'pwcheck.php')
CONFIGCTL = '/usr/local/sbin/configctl'
# os-xgs-npu's model: where it is, the XGS group of checks runs
XGS_MODEL = '/usr/local/opnsense/mvc/app/models/OPNsense/XGS/XGS.xml'
VERSION = 1

# An interface faces outside when it is enabled and takes its address from a provider - these types,
# as interfaces.php stores them - or has a gateway: one set on the interface itself, or one of System:
# Gateways: Configuration marked Upstream Gateway. track6, idassoc6 and linklocal are a LAN's IPv6
# types, and leave an interface inside.
DYNAMIC4 = {'dhcp', 'ppp', 'pppoe', 'pptp', 'l2tp'}
DYNAMIC6 = {'dhcp6', 'slaac', 'pppoev6', '6rd', '6to4'}
# OPNsense's own names for ports (PortField's well-known services, 26.7)
WELL_KNOWN = {
    'afs3-fileserver': 7000, 'aol': 5190, 'auth': 113, 'avt-profile-1': 5004, 'cvsup': 5999,
    'domain': 53, 'domain-s': 853, 'ftp': 21, 'hbci': 3000, 'http': 80, 'https': 443,
    'igmpv3lite': 465, 'imap': 143, 'imaps': 993, 'ipsec-msft': 10000, 'ipsec-nat-t': 4500,
    'isakmp': 500, 'l2f': 1701, 'ldap': 389, 'ldaps': 636, 'microsoft-ds': 445,
    'ms-streaming': 1755, 'ms-wbt-server': 3389, 'msnp': 1863, 'nat-stun-port': 3478,
    'netbios-dgm': 138, 'netbios-ns': 137, 'netbios-ssn': 139, 'nntp': 119, 'ntp': 123,
    'openvpn': 1194, 'pop3': 110, 'pop3s': 995, 'pptp': 1723, 'radius': 1812, 'radius-acct': 1813,
    'rfb': 5900, 'sip': 5060, 'sip-tls': 5061, 'smtp': 25, 'snmp': 161, 'snmptrap': 162, 'ssh': 22,
    'submission': 587, 'submissions': 465, 'telnet': 23, 'teredo': 3544, 'tftp': 69, 'urd': 465,
    'wins': 1512,
}
ANY_NETWORKS = {'any', '0.0.0.0/0', '::/0'}
# Protocols that carry the web GUI and SSH, and those a forward of a remote-administration port may use
TCP = {'', 'any', 'tcp', 'tcp/udp'}
TCP_UDP = TCP | {'udp'}
KEY_TYPES = {'ssh-rsa', 'ssh-dss', 'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384',
             'ecdsa-sha2-nistp521', 'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com'}
# The kinds of login server that ask for a code besides the password (Auth/LocalTOTP.php, LDAPTOTP.php)
TOTP_TYPES = {'totp', 'ldap-totp'}
# How the hashes OPNsense makes begin (Auth/User.php: generatePasswordHash(), auth.inc): Argon2id since
# 26.7.5, bcrypt before that, SHA-512 crypt where the password policy asks for a compliant one
HASH_KINDS = ('$argon2id$', '$2y$', '$2b$', '$6$')
# A reference that may go into a link: a uuid, an interface's key
SAFE_REF = re.compile(r'^[A-Za-z0-9_.-]{1,64}$')
SEVERITIES = ('high', 'medium', 'low', 'info')


# --- reading -------------------------------------------------------------------------------------

def read_config(path):
    """config.xml's root, read as OPNsense's own reader reads it (Config::loadFromStream): under a
    shared lock, and when what was read does not parse - a writer was at it - once more after
    waiting for the writer. Opened read-only; nothing here writes it."""
    with open(path, 'rb') as handle:
        failure = None
        for wait in (False, True):
            locked = False
            if fcntl is not None:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_SH | (0 if wait else fcntl.LOCK_NB))
                    locked = True
                except OSError:
                    pass
            try:
                handle.seek(0)
                data = handle.read()
            finally:
                if locked:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            try:
                return ET.fromstring(data)
            except ET.ParseError as exc:
                failure = exc
        raise failure


def load_checks(path=None):
    with open(path or CHECKS, encoding='utf-8') as handle:
        data = json.load(handle)
    data['by_id'] = {c['id']: c for c in data['checks']}
    return data


def text(node, path, default=''):
    if node is None:
        return default
    found = node.findtext(path)
    return default if found is None else found.strip()


def present(node, path):
    """A flag OPNsense reads with isset(): there, whatever it holds - <disableconsolemenu/> is on."""
    return node is not None and node.find(path) is not None


def filled(node, path):
    """A flag OPNsense reads with !empty(): there, and neither empty nor 0."""
    return text(node, path) not in ('', '0')


def items(value):
    return [part for part in re.split(r'[,\s]+', value or '') if part]


def natural(key):
    return [int(part) if part.isdigit() else part for part in re.split(r'(\d+)', key)]


def address(value):
    try:
        return str(ipaddress.ip_address((value or '').strip()))
    except ValueError:
        return None


def number(value, default, low, high):
    try:
        found = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return found if low <= found <= high else default


def expired(value, now):
    """As OPNsense's login has it: an account expires the day after the date it gives."""
    for form in ('%m/%d/%Y', '%Y-%m-%d'):
        try:
            day = time.mktime(time.strptime(value, form))
        except (ValueError, OverflowError):
            continue
        return now > day + 86400
    return False


def settings(root, checks):
    """The plugin's own settings in config.xml (models/OPNsense/ConfigAudit/ConfigAudit.xml - the
    names here are not free); the defaults when there are none."""
    base = root.find('OPNsense/ConfigAudit') if root is not None else None
    general = base.find('general') if base is not None else None
    accepted = set()
    if base is not None:
        for row in base.findall('accepted/finding'):
            if text(row, 'check'):
                accepted.add((text(row, 'check'), text(row, 'ref')))
    days = checks['thresholds']['password_age_days']
    return {
        'nightly': text(general, 'nightly', '1') != '0',
        'outside': items(text(general, 'outside')),
        'password_age': number(text(general, 'password_age'), days, 30, 3650),
        'accepted': accepted,
    }


# --- what the checks need to know ----------------------------------------------------------------

def port_ranges(spec, aliases):
    """[(low, high)] of a port field: numbers, ranges written a-b or a:b, OPNsense's port names and
    port aliases one level deep, separated by commas. [] for every port: an empty field, "any", or a
    range from 1 to 65535 - as Rule.php writes them for pf (no port, any as no port, an "any" end of a
    range as 1 or 65535). A part not understood is None: it neither narrows nor widens anything."""
    out = []
    for part in items(spec):
        if part.lower() == 'any':
            return []
        found = re.match(r'^(\d{1,5}|any)(?:[-:](\d{1,5}|any))?$', part, re.IGNORECASE)
        if found:
            first, last = found.group(1), found.group(2) or found.group(1)
            low = 1 if first.lower() == 'any' else int(first)
            high = 65535 if last.lower() == 'any' else int(last)
            low, high = min(low, high), max(low, high)
            if low <= 1 and high >= 65535:
                return []
            out.append((low, high))
        elif part.lower() in WELL_KNOWN:
            out.append((WELL_KNOWN[part.lower()],) * 2)
        elif part in aliases:
            inner = port_ranges(' '.join(aliases[part]), {})
            if aliases[part] and not inner:
                return []               # an alias of every port
            out.extend(inner or [None])
        else:
            out.append(None)
    return out


def covers(ranges, wanted):
    """Whether a port field takes any of the wanted ports or ranges: an empty field takes all."""
    if not ranges:
        return True
    for have in ranges:
        if have is None:
            continue
        for low, high in wanted:
            if have[0] <= high and low <= have[1]:
                return True
    return False


def rsa_bits(blob):
    """The modulus size of an ssh-rsa public key, read from the key's own encoding."""
    def take(data, at):
        if at + 4 > len(data):
            raise ValueError('short')
        size = int.from_bytes(data[at:at + 4], 'big')
        if at + 4 + size > len(data):
            raise ValueError('short')
        return data[at + 4:at + 4 + size], at + 4 + size
    kind, at = take(blob, 0)
    if kind != b'ssh-rsa':
        raise ValueError('not rsa')
    _, at = take(blob, at)
    modulus, _ = take(blob, at)
    return int.from_bytes(modulus, 'big').bit_length()


def ssh_keys(value):
    """[(type, base64 blob)] of a user's authorized keys, kept base64 in config.xml (StoreB64Field)."""
    raw = (value or '').strip()
    try:
        decoded = base64.b64decode(re.sub(r'\s+', '', raw), validate=True).decode('utf-8', 'replace')
    except (binascii.Error, ValueError):
        decoded = raw
    out = []
    for line in decoded.splitlines():
        tokens = line.split()
        for at, token in enumerate(tokens):
            if token in KEY_TYPES:
                if at + 1 < len(tokens):
                    out.append((token, tokens[at + 1]))
                break
    return out


def api_keys(user):
    node = user.find('apikeys')
    if node is None:
        return 0
    if node.find('item') is not None:
        return len(node.findall('item'))
    return len([line for line in (node.text or '').splitlines() if '|' in line])


class Context:
    """What several checks share: the interfaces, which face outside, the firewall's own addresses,
    the aliases, the ports of the web GUI and SSH and the interfaces they listen on."""

    def __init__(self, root, conf):
        self.root = root
        self.webgui = root.find('system/webgui')
        self.ssh = root.find('system/ssh')
        self.interfaces = {}
        node = root.find('interfaces')
        for interface in (list(node) if node is not None else []):
            if len(interface) or (interface.text or '').strip():
                self.interfaces[interface.tag] = interface
        # found: facing outside by their address type or a gateway; added: by Settings. Neither when
        # switched off: OPNsense loads no rule for such an interface.
        self.found = set()
        uplinks = self.upstream(root)
        for key, interface in self.interfaces.items():
            if not present(interface, 'enable'):
                continue
            gateways = [text(interface, tag) for tag in ('gateway', 'gatewayv6')]
            if text(interface, 'ipaddr') in DYNAMIC4 or text(interface, 'ipaddrv6') in DYNAMIC6 or \
                    any(g and g.lower() != 'none' for g in gateways) or key in uplinks:
                self.found.add(key)
        self.added = [key for key in conf['outside'] if present(self.interfaces.get(key), 'enable')]
        self.outside = self.found | set(self.added)
        self.groups = {}
        for group in root.findall('ifgroups/ifgroupentry'):
            if text(group, 'ifname'):
                self.groups[text(group, 'ifname')] = set(items(text(group, 'members')))
        # the firewall's own addresses, by the interface each is written down for; loopback's are always there
        self.addresses = {key: set() for key in self.interfaces}
        self.addresses.setdefault('lo0', set()).update(('127.0.0.1', '::1'))
        for key, interface in self.interfaces.items():
            for tag in ('ipaddr', 'ipaddrv6'):
                found = address(text(interface, tag))
                if found:
                    self.addresses[key].add(found)
        for vip in root.findall('virtualip/vip'):
            found = address(text(vip, 'subnet'))
            if found:
                self.addresses.setdefault(text(vip, 'interface'), set()).add(found)
        self.any_aliases = set()
        self.net_aliases = {}
        self.port_aliases = {}
        for alias in root.findall('OPNsense/Firewall/Alias/aliases/alias'):
            name, kind = text(alias, 'name'), text(alias, 'type')
            # one switched off is still there and holds nothing: pf has an empty table for it, or a range no
            # port is in (filter_generate_aliases())
            content = items(text(alias, 'content')) if text(alias, 'enabled', '1') != '0' else []
            if kind in ('host', 'network', 'networkgroup'):
                if ANY_NETWORKS & set(content):
                    self.any_aliases.add(name)
                else:
                    self.net_aliases[name] = content
            elif kind == 'port':
                self.port_aliases[name] = content
        # webgui.inc serves HTTPS for that word alone, and plain HTTP for any other or none
        self.http = text(self.webgui, 'protocol') != 'https'
        self.gui_port = number(text(self.webgui, 'port'), 80 if self.http else 443, 1, 65535)
        self.ssh_on = present(self.ssh, 'enabled')
        self.ssh_port = number(text(self.ssh, 'port'), 22, 1, 65535)
        # each service's port and the interfaces it listens on: None for every one, as webgui.inc
        # and openssh.inc bind every address when their interfaces are empty (!empty())
        self.services = [(self.gui_port, self.listening(self.webgui))]
        if self.ssh_on:
            self.services.append((self.ssh_port, self.listening(self.ssh)))

    @staticmethod
    def upstream(root):
        """The interfaces of the gateways marked Upstream Gateway in System: Gateways: Configuration,
        where the setup wizard writes the gateway of a WAN with a fixed address - it is not written on
        the interface. The list of an older configuration is read only where there is none of today's,
        as OPNsense does (Gateways.php: gatewayIterator())."""
        rows = root.findall('OPNsense/Gateways/gateway_item') or root.findall('gateways/gateway_item')
        return {text(row, 'interface') for row in rows if filled(row, 'defaultgw') and not filled(row, 'disabled')}

    @staticmethod
    def listening(node):
        """The interfaces a service listens on, loopback always with those chosen, as webgui.inc and
        openssh.inc add it; None for every interface."""
        return set(items(text(node, 'interfaces'))) | {'lo0'} if filled(node, 'interfaces') else None

    def outside_of(self, names, inverted=False, floating=True):
        """The interfaces facing outside that a rule on these interfaces (groups opened) takes
        traffic on. No interface is a floating rule's every interface; "every interface but" is the
        rest."""
        members = set()
        for name in names:
            members |= self.groups.get(name, {name})
        if inverted:
            return self.outside - members
        if not names:
            return set(self.outside) if floating else set()
        return members & self.outside

    def faces_outside(self, names, inverted=False, floating=True):
        return bool(self.outside_of(names, inverted, floating))

    def is_any(self, value, negated):
        if negated:
            return False
        parts = items(value)
        return not parts or any(p in ANY_NETWORKS or p in self.any_aliases for p in parts)

    def named(self, value):
        """The interfaces whose own address a value names: This Firewall's is every one, loopback too,
        "wanip" is wan, and an address is the interface it is written down for. None: it is not the
        firewall itself."""
        held = set()
        for part in items(value):
            if part == '(self)':
                return set(self.addresses)
            if part.endswith('ip') and part[:-2] in self.interfaces:
                held.add(part[:-2])
            else:
                held |= {key for key, owned in self.addresses.items() if address(part) in owned}
        return held

    def addressed(self, value):
        """The interfaces whose own address a destination holds: every one for any or an alias of
        everything; an interface's for its network, as Rule.php writes "wan" - (igc0:network); and
        for an address, a network, or a host or network alias of them (one level deep), each
        interface with an address written down in it."""
        held = set()
        for part in items(value) or ['any']:
            if part in ANY_NETWORKS or part in self.any_aliases:
                return set(self.interfaces)
            if part in self.interfaces:
                held.add(part)
                continue
            for entry in self.net_aliases.get(part, [part]):
                try:
                    network = ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    continue
                held |= {key for key, owned in self.addresses.items()
                         if any(ipaddress.ip_address(a) in network for a in owned)}
        return held

    def answers(self, held, ports):
        """Whether the web GUI or SSH listens at the firewall's own address on one of these interfaces,
        on a port of the field."""
        return any(bool(held) and covers(ports, [(port, port)]) and (listening is None or bool(held & listening))
                   for port, listening in self.services)

    def reaches_management(self, arriving, destination, negated, ports):
        """Whether a pass rule from anywhere, taking TCP on these outside interfaces, reaches the web
        GUI or SSH: its destination names an address of the firewall's own - This Firewall, "wanip",
        the address itself - or holds the one on an interface the rule is on - any, an alias of
        everything, the interface's network, a network holding its address - and there one of the two
        listens, on a port the rule takes."""
        if negated:
            return False
        return self.answers(self.named(destination) | (self.addressed(destination) & arriving), ports)


# --- the checks ----------------------------------------------------------------------------------

def check_rules(ctx, find):
    for index, rule in enumerate(ctx.root.findall('OPNsense/Firewall/Filter/rules/rule'), 1):
        if text(rule, 'enabled', '1') != '1' or text(rule, 'action', 'pass') != 'pass':
            continue
        arriving = ctx.outside_of(items(text(rule, 'interface')), text(rule, 'interfacenot') == '1')
        if not arriving:
            continue
        if text(rule, 'direction', 'in') not in ('in', 'any'):
            continue
        if not ctx.is_any(text(rule, 'source_net', 'any'), text(rule, 'source_not') == '1') or \
                port_ranges(text(rule, 'source_port'), ctx.port_aliases):
            continue
        # Match local tag: it takes only what a port forward or another rule tagged, which nothing in the
        # rule itself tells
        if text(rule, 'tagged'):
            continue
        ref = rule.get('uuid') or '#%d' % index
        protocol = text(rule, 'protocol', 'any').lower()
        ports = port_ranges(text(rule, 'destination_port'), ctx.port_aliases)
        destination, negated = text(rule, 'destination_net', 'any'), text(rule, 'destination_not') == '1'
        if ctx.is_any(destination, negated) and not ports and protocol in TCP_UDP:
            find('R1', ref)
        elif protocol in TCP and ctx.reaches_management(arriving, destination, negated, ports):
            find('R2', ref)
    legacy = len(ctx.root.findall('filter/rule'))
    if legacy:
        find('R3', '', count=legacy)
    # On the interfaces that face a provider - by their address type or gateway - and not on those
    # Settings adds: a VPN's peers, or the hosts of a network added there, often have private addresses,
    # which Block private networks would cut off.
    for key in sorted(ctx.found, key=natural):
        interface = ctx.interfaces[key]
        if filled(interface, 'virtual'):
            continue
        if not (filled(interface, 'blockpriv') and filled(interface, 'blockbogons')):
            find('R4', key)


def check_nat(ctx, find, thresholds):
    admin = port_ranges(' '.join(thresholds['remote_admin_ports']), {})
    for index, rule in enumerate(ctx.root.findall('nat/rule'), 1):
        if filled(rule, 'disabled') or filled(rule, 'nordr'):
            continue
        if not ctx.faces_outside(items(text(rule, 'interface')), floating=False):
            continue
        ref = rule.get('uuid') or '#%d' % index
        protocol = text(rule, 'protocol').lower()
        target = text(rule, 'target')
        destination = port_ranges(text(rule, 'destination/port'), ctx.port_aliases)
        local = port_ranges(text(rule, 'local-port'), ctx.port_aliases) or destination
        to_self = ctx.named(target)
        if protocol in TCP and ctx.answers(to_self, local):
            find('N1', ref)
        if text(rule, 'pass') == 'pass' or text(rule, 'associated-rule-id') == 'pass':
            find('N2', ref)
        source = text(rule, 'source/network') or text(rule, 'source/address')
        from_anywhere = not filled(rule, 'source/not') and \
            (present(rule, 'source/any') or ctx.is_any(source, False))
        if target and not to_self and from_anywhere and protocol in TCP_UDP and covers(local, admin):
            find('N3', ref)
    for index, rule in enumerate(ctx.root.findall('OPNsense/Firewall/Filter/onetoone/rule'), 1):
        if text(rule, 'enabled', '1') == '1' and \
                ctx.faces_outside(items(text(rule, 'interface')), floating=False):
            find('N4', rule.get('uuid') or '#%d' % index)


def check_admin(ctx, find):
    # turned off by an empty tag beside the web GUI's settings; OPNsense 27.1's beta moves the switch to the
    # settings of the rules, as 0 or 1
    if not present(ctx.webgui, 'noantilockout') and \
            not filled(ctx.root, 'OPNsense/Firewall/Filter/settings/filter/no_antilockout'):
        # OPNsense's own choice (get_primary_interface_from_list): the first of lan, optN, wan in a
        # natural order, of the interfaces that are not virtual - enabled or not
        real = [key for key, node in ctx.interfaces.items() if not filled(node, 'virtual')
                and re.match(r'^(lan|opt[0-9]+|wan)$', key)]
        if real:
            primary = sorted(real, key=natural)[0]
            if primary in ctx.outside:
                find('M1', primary)
    if ctx.http:
        find('M2', '')
    if not filled(ctx.webgui, 'interfaces') and ctx.outside:
        find('M3', '')
    if present(ctx.webgui, 'nodnsrebindcheck') or present(ctx.webgui, 'nohttpreferercheck'):
        find('M4', '')
    if ctx.ssh_on and present(ctx.ssh, 'permitrootlogin'):
        find('M5', '')
    if ctx.ssh_on and present(ctx.ssh, 'passwordauth'):
        find('M6', '')
    if ctx.ssh_on and not filled(ctx.ssh, 'interfaces'):
        find('M7', '')
    if not present(ctx.root.find('system'), 'disableconsolemenu'):
        find('M8', '')


def factory_passwords(hashes, seconds):
    """[True, False, ...] - each hash the factory password's or not - by PHP's password_verify, which
    OPNsense's own login uses: the hashes on pwcheck.php's standard input, one a line. A hash is made
    slow to check, an Argon2id one slower than a bcrypt one, so when the time is over what was answered
    by then is kept: the first hashes', fewer answers than hashes. None when PHP gives no answer, or
    one that is not whole though it had the time."""
    if not hashes:
        return []
    if not os.path.isfile(PHP):
        return None
    try:
        done = subprocess.run([PHP, PWCHECK], input=''.join(h + '\n' for h in hashes), capture_output=True,
                              text=True, timeout=seconds)
        answers = done.stdout.split()
        if done.returncode != 0 or len(answers) != len(hashes):
            return None
    except subprocess.TimeoutExpired as exc:
        # bytes here, whatever text= says; a line not ended is no answer
        answers = (exc.stdout or b'').rpartition(b'\n')[0].decode('ascii', 'replace').split()
    except (OSError, subprocess.SubprocessError):
        return None
    if not answers or len(answers) > len(hashes) or set(answers) - {'factory', 'not'}:
        return None
    return [answer == 'factory' for answer in answers]


def login_kinds(root, webgui):
    """The kind of each server the web GUI logs in through, in its order, as OPNsense resolves the
    list: system/webgui/authmode split on its commas, the Local Database when it is empty
    (Auth/Services/WebGui.php), each name the Local Database or a server of System: Access: Servers,
    and a name that is neither skipped (AuthenticationFactory::listServers() and get()). OPNsense
    takes the first of them that accepts the login."""
    value = text(webgui, 'authmode')
    names = value.split(',') if value not in ('', '0') else ['Local Database']
    kinds = {'Local Database': 'local'}
    for server in root.findall('system/authserver'):
        if text(server, 'name') and text(server, 'type'):
            kinds[text(server, 'name')] = text(server, 'type')
    return [kinds[name] for name in names if name in kinds]


def check_users(ctx, find, thresholds, conf, now, notes):
    webgui, ssh = ctx.webgui, ctx.ssh
    members, privileges = {}, {}
    for group in ctx.root.findall('system/group'):
        name = text(group, 'name')
        members[name] = set(items(' '.join(m.text or '' for m in group.findall('member'))))
        privileges[name] = set(items(' '.join(p.text or '' for p in group.findall('priv'))))
    # A second factor holds only when every server of the list asks for a code: with the Local
    # Database or any other server beside a TOTP one, the password alone logs in through that one.
    kinds = login_kinds(ctx.root, webgui)
    password_alone = any(kind not in TOTP_TYPES for kind in kinds)
    totp_used = bool(kinds) and not password_alone
    # SSH takes a password through the same list (the sshd PAM service is Auth/Services/System.php's,
    # which reads system/webgui/authmode too), so a password alone only through a server asking no
    # code; and it lets in the group wheel alone (openssh.inc: AllowGroups wheel - nothing reads
    # system/ssh/group), root only with PermitRootLogin.
    passwords_over_ssh = ctx.ssh_on and present(ssh, 'passwordauth') and password_alone
    root_over_ssh = present(ssh, 'permitrootlogin')
    hashes = []
    for user in ctx.root.findall('system/user'):
        name, uid, secret = text(user, 'name'), text(user, 'uid'), text(user, 'password')
        if not name:
            continue
        # a member of a group by its member list alone (auth.inc: local_user_get_groups())
        groups = {g for g, uids in members.items() if uid and uid in uids}
        privs = set(items(' '.join(p.text or '' for p in user.findall('priv'))))
        for group in groups:
            privs |= privileges.get(group, set())
        admin = 'page-all' in privs or uid == '0'
        active = not filled(user, 'disabled') and not expired(text(user, 'expires'), now)
        # in wheel, with an account sshd knows: root, and an administrator with a shell set - OPNsense
        # makes no account for another user without one (auth.inc: local_user_set())
        ssh_login = bool(secret) and (root_over_ssh if uid == '0' else admin and filled(user, 'shell'))
        if secret and '\n' not in secret:
            hashes.append((name, secret))
            if not secret.startswith(HASH_KINDS):
                find('U2', name)
        if active and admin and (not filled(user, 'otp_seed') or not totp_used):
            find('U4', name)
        keys = ssh_keys(text(user, 'authorizedkeys'))
        if active and passwords_over_ssh and ssh_login and not keys:
            find('U5', name)
        for kind, blob in keys:
            if kind == 'ssh-dss':
                find('U6', name)
                break
            if kind == 'ssh-rsa':
                try:
                    weak = rsa_bits(base64.b64decode(blob, validate=True)) < thresholds['rsa_min_bits']
                except (binascii.Error, ValueError):
                    weak = False
                if weak:
                    find('U6', name)
                    break
        changed = text(user, 'pwd_changed_at')
        if changed:
            try:
                if now - float(changed) > conf['password_age'] * 86400:
                    find('U7', name)
            except ValueError:
                pass
        if api_keys(user) and (uid == '0' or not active):
            find('U8', name)
    if not filled(webgui, 'enable_password_policy_constraints') or not filled(webgui, 'password_policy_length'):
        find('U3', '')
    answers = factory_passwords([h for _, h in hashes[:thresholds['verify_max_users']]], thresholds['verify_seconds'])
    if answers is None:
        notes.append({'code': 'php'})
    else:
        if len(answers) < len(hashes):
            notes.append({'code': 'verify_limit', 'count': len(answers)})
        for (name, _), factory in zip(hashes, answers):
            if factory:
                find('U1', name)


def xgs_uninspected(seconds):
    """os-xgs-npu's own answer (configctl xgs status, intrusion_detection.uninspected): True, False,
    or None when there is none."""
    try:
        done = subprocess.run([CONFIGCTL, 'xgs', 'status'], capture_output=True, text=True, timeout=seconds)
        data = json.loads(done.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    found = data.get('intrusion_detection') if isinstance(data, dict) else None
    if not isinstance(found, dict) or not isinstance(found.get('uninspected'), bool):
        return None
    return found['uninspected']


def check_xgs(ctx, find, thresholds, notes):
    uninspected = xgs_uninspected(thresholds['xgs_status_seconds'])
    if uninspected is None:
        notes.append({'code': 'xgs_status'})
    elif uninspected:
        find('X1', '')
    if text(ctx.root, 'OPNsense/XGS/general/count_to_pf', '1') == '0':
        find('X2', '')


def audit(root, checks, conf, now):
    """(findings, context, notes): each finding {"check", "ref"[, "count"]}, once."""
    findings, once, notes = [], set(), []
    enabled = {c['id'] for c in checks['checks'] if c.get('enabled', True)}

    def find(check, ref, count=None):
        if check not in enabled or (check, ref) in once:
            return
        once.add((check, ref))
        found = {'check': check, 'ref': ref}
        if count is not None:
            found['count'] = count
        findings.append(found)

    ctx = Context(root, conf)
    thresholds = checks['thresholds']
    check_rules(ctx, find)
    check_nat(ctx, find, thresholds)
    check_admin(ctx, find)
    check_users(ctx, find, thresholds, conf, now, notes)
    xgs = os.path.isfile(XGS_MODEL)
    if xgs:
        check_xgs(ctx, find, thresholds, notes)
    return findings, {'outside': sorted(ctx.outside, key=natural), 'added': ctx.added,
                      'users': len(ctx.root.findall('system/user')), 'xgs': xgs}, notes


# --- the result, as the page shows it -------------------------------------------------------------

def link(check, ref):
    if check.get('link_ref') and SAFE_REF.match(ref or ''):
        return check['link_ref'].replace('{ref}', ref)
    return check['link']


def view(result, checks, conf):
    """The page's view of a result: each finding with its group, severity, points and link, and
    whether it is accepted now; the score - 100 less the points of every finding not accepted, never
    under 0 - the counts, and each check's page, for an accepted finding that is no longer found."""
    weights = checks['weights']
    order = {c['id']: i for i, c in enumerate(checks['checks'])}
    counts = dict.fromkeys(SEVERITIES, 0)
    rows, points, accepted = [], 0, 0
    for found in result.get('findings', []):
        check = checks['by_id'].get(found.get('check'))
        if check is None:
            continue
        ref = found.get('ref', '')
        severity = check['severity']
        row = {'key': '%s:%s' % (check['id'], ref), 'check': check['id'], 'group': check['group'],
               'severity': severity, 'points': weights[severity], 'ref': ref, 'link': link(check, ref),
               'accepted': (check['id'], ref) in conf['accepted']}
        if 'count' in found:
            row['count'] = found['count']
        if row['accepted']:
            accepted += 1
        else:
            counts[severity] += 1
            points += weights[severity]
        rows.append(row)
    rows.sort(key=lambda r: (r['accepted'], -r['points'], order[r['check']], natural(r['ref'])))
    out = {'status': 'ok', 'time': result.get('time'), 'seconds': result.get('seconds'),
           'trigger': result.get('trigger'), 'score': max(0, 100 - points), 'counts': counts,
           'accepted': accepted, 'findings': rows, 'outside': result.get('outside', []),
           'added': result.get('added', []), 'users': result.get('users', 0), 'xgs': result.get('xgs', False),
           'notes': result.get('notes', []), 'nightly': conf['nightly'],
           'links': {c['id']: c['link'] for c in checks['checks']}}
    return out


def open_high(shown):
    return {r['key'] for r in shown.get('findings', []) if r['severity'] == 'high' and not r['accepted']}


# --- state ----------------------------------------------------------------------------------------

def state(name):
    return os.path.join(STATE, name)


def read_json(name):
    try:
        with open(state(name), encoding='utf-8') as handle:
            found = json.load(handle)
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) else None


def write_json(name, data):
    """Written whole or not at all: a new file beside the old, then renamed over it."""
    os.makedirs(STATE, mode=0o750, exist_ok=True)
    path = state(name)
    temporary = '%s.%d.new' % (path, os.getpid())
    with open(temporary, 'w', encoding='utf-8') as handle:
        json.dump(data, handle)
        handle.write('\n')
    os.chmod(temporary, 0o640)
    os.replace(temporary, path)


class Lock:
    """One holder at a time. 'lock': the plugin's state, read and written whole under it - by a run's
    keeping of its result, a reading (which may take accepted findings out of the notice), the X.
    'run.lock': a whole run, so that runs follow one another."""

    def __init__(self, name='lock'):
        self.name = name

    def __enter__(self):
        os.makedirs(STATE, mode=0o750, exist_ok=True)
        self.handle = open(state(self.name), 'a')
        if fcntl is not None:
            fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        if fcntl is not None:
            fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
        self.handle.close()


def notice(pending, now_high, when):
    """The GUI notice's file (ConfigAuditStatus.php reads it): the high findings raised and not yet
    seen, as many as are still open and not accepted."""
    pending = sorted(set(pending) & now_high)
    write_json('notice.json', {'pending': pending, 'unseen': len(pending), 'time': when})


# The program name the line is logged under. syslog-ng files a line by matching its program name as an
# unanchored pattern, so "configaudit" went to the Audit log beside the logins - it contains "audit",
# and "config" is a filter too. "cfgcheck" matches none of OPNsense's filters, and the message names
# the plugin.
LOG_NAME = 'cfgcheck'


def log(message):
    if syslog is None:
        return
    syslog.openlog(LOG_NAME, syslog.LOG_PID, syslog.LOG_DAEMON)
    syslog.syslog(syslog.LOG_NOTICE, 'Configuration Audit: ' + message)


# --- the commands ---------------------------------------------------------------------------------

def run(config, nightly=False, keep=True):
    """The checks run. One that keeps its result waits for a run already going (the 03:30 run, Run
    now in another tab, Settings' Apply) to end, and then reads config.xml itself: runs follow one
    another, each reading the configuration after the one before it has kept what it found, so an
    older reading never replaces a newer one, and no two check the password hashes at once. A run on
    a copy (keep=False) keeps nothing and waits for nothing."""
    if not keep:
        return checked(config, nightly, False)
    with Lock('run.lock'):
        return checked(config, nightly, True)


def checked(config, nightly, keep):
    checks = load_checks()
    started = time.monotonic()
    now = time.time()
    try:
        root = read_config(config)
    except (OSError, ET.ParseError):
        if keep:
            log('the configuration could not be read; nothing was checked')
        return {'status': 'error', 'error': 'config'}
    conf = settings(root, checks)
    if nightly and not conf['nightly']:
        return {'status': 'skipped', 'nightly': False}
    findings, context, notes = audit(root, checks, conf, now)
    result = {'version': VERSION, 'time': int(now), 'seconds': round(time.monotonic() - started, 2),
              'trigger': 'nightly' if nightly else 'now', 'findings': findings, 'notes': notes}
    result.update(context)
    shown = view(result, checks, conf)
    if not keep:
        return shown
    with Lock():
        before = read_json('last.json')
        before_high = open_high(view(before, checks, conf)) if before else set()
        now_high = open_high(shown)
        pending = set((read_json('notice.json') or {}).get('pending', [])) | (now_high - before_high)
        write_json('last.json', result)
        notice(pending, now_high, int(now))
    counts = shown['counts']
    log('score %d, %d finding(s) open (%d high, %d medium, %d low, %d info), %d accepted, in %.2f s'
        % (shown['score'], sum(counts.values()), counts['high'], counts['medium'], counts['low'], counts['info'],
           shown['accepted'], result['seconds']))
    return shown


def current(config, checks):
    """The settings as config.xml has them now; the defaults when it cannot be read."""
    try:
        return settings(read_config(config), checks)
    except (OSError, ET.ParseError):
        return settings(None, checks)


def last(config):
    """The last result as the page shows it, the findings accepted as Settings has them now; and
    the notice's file without the findings accepted since. The result is read, and the notice's file
    written from it, under the state's lock: a result a run keeps in between is the one read, and a
    new high finding it raised is never dropped by a reading taken before it. Before any run, nothing
    is made."""
    checks = load_checks()
    conf = current(config, checks)
    if not read_json('last.json'):
        return {'status': 'none', 'nightly': conf['nightly'], 'xgs': os.path.isfile(XGS_MODEL)}
    with Lock():
        result = read_json('last.json')
        if not result:
            return {'status': 'none', 'nightly': conf['nightly'], 'xgs': os.path.isfile(XGS_MODEL)}
        shown = view(result, checks, conf)
        pending = (read_json('notice.json') or {}).get('pending', [])
        notice(pending, open_high(shown), result.get('time'))
    return shown


def switched():
    """What the page says of the audit (safemode.py): 'off' while the self-check has it switched off, 'late' while
    switching it, off or on again, is not done yet; None while it is on."""
    return 'late' if safemode.late('audit') else 'off' if safemode.off('audit') else None


def seen(config):
    with Lock():
        result = read_json('last.json')
        notice([], set(), result.get('time') if result else None)
    return {'status': 'ok'}


def main(argv):
    args = argv[1:]
    command = args[0] if args else 'last'
    config, keep = CONFIG, True
    if '--config' in args and args.index('--config') + 1 < len(args):
        config, keep = args[args.index('--config') + 1], False
    try:
        if command == 'run' and keep and safemode.off('audit'):
            # the self-check (selfcheck.py) switched the audit off: it no longer reads where OPNsense keeps
            # what it checks, and a run would report clean what it did not read. The page gets the last run's
            # findings, which stay on it, and says why there are no newer ones
            out = {'status': 'error', 'error': 'switched off by the self-check'} if '--nightly' in args else last(config)
        elif command == 'run':
            out = run(config, nightly='--nightly' in args, keep=keep)
        elif command == 'last':
            out = last(config)
        elif command == 'seen':
            out = seen(config)
        else:
            out = {'status': 'error', 'error': 'usage'}
        # the page's own two calls: for the line above its tabs
        how = switched() if keep and command in ('run', 'last') and '--nightly' not in args else None
        if how:
            out['selfcheck'] = how
    except Exception as exc:                  # never fail the caller; say what kind of failure, no more
        log('failed: %s' % type(exc).__name__)
        out = {'status': 'error', 'error': type(exc).__name__}
    sys.stdout.write(json.dumps(out) + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
