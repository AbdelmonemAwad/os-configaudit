<picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-configaudit-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-configaudit-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-configaudit-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-configaudit-narrow-light.svg">
  <img src="https://npuforge.org/readme/top/os-configaudit-light.svg" alt="os-configaudit - The firewall’s configuration checked, with a score. os-xgs-npu turns two, December 2024 to December 2026. Thank you to everyone who tested, reported and contributed. Happy New Year 2027." width="100%">
</picture>

<p align="center">⚠️ <a href="https://npuforge.org/before-you-install/"><b>Before you install</b></a>: no warranty &middot; official source and licence</p>

<p align="center">
  <a href="https://github.com/AbdelmonemAwad/os-configaudit/releases/latest"><img alt="the newest release" src="https://img.shields.io/github/v/release/AbdelmonemAwad/os-configaudit?sort=semver&amp;style=flat-square&amp;label=release&amp;color=8250df"></a>
  <a href="https://github.com/AbdelmonemAwad/os-configaudit/actions/workflows/checks.yml"><img alt="checks on main" src="https://img.shields.io/github/actions/workflow/status/AbdelmonemAwad/os-configaudit/checks.yml?branch=main&amp;style=flat-square&amp;label=checks"></a>
  <a href="https://www.bestpractices.dev/projects/17975"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17975/badge"></a>
  <a href="LICENSE"><img alt="licence: BSD-2-Clause" src="https://img.shields.io/badge/licence-BSD--2--Clause-blue.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="OPNsense 26.7" src="https://img.shields.io/badge/OPNsense-26.7-d94f00.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/opnsense-arabic"><img alt="the page in English and in Arabic" src="https://img.shields.io/badge/GUI-English%20%C2%B7%20Arabic-2da44e.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/os-xgs-npu"><img alt="part of os-xgs-npu" src="https://img.shields.io/badge/part%20of-os--xgs--npu-9a6700.svg?style=flat-square"></a>
</p>

# Configuration Audit for OPNsense

A checklist run against the firewall's configuration - rules, NAT, administration, passwords - with a score and a link to the page that fixes each finding.

**How to use its page**, tab by tab, with pictures and what each value means:
[the user guide](https://npuforge.org/docs/manual/configuration-audit/), and
[the same in Arabic](https://npuforge.org/ar/manual/configuration-audit/).

> **1.0.7, the latest release (2027-01-02).** The first part is here since 1.0.0, the first release
> (2026-12-02): the audit, read only, its 26 checks, the score, and a page with each finding and the
> OPNsense page that fixes it. 1.0.7 has every column of its tables in reach in a window of 1280 pixels, and
> opens *full help* again; 1.0.6 writes the score the right way round on an Arabic page; 1.0.5 takes
> Argon2id passwords as good and sees a WAN with a fixed address as outside, so new findings can appear;
> 1.0.1 to 1.0.4 changed its self-check, its source headers and its comments, as each release's notes say.
> What was run is under
> [What is tested](#what-is-tested).
>
> **Tried on two appliances (2026-11-21 to 2026-12-28).** Installed, run, read through its page's API
> and removed on the second XGS 3300 and the XGS 136; its page opened in a browser and used on the 3300.

<p align="center"><b>Contents:</b> <a href="#what-it-does">What it does</a> &middot; <a href="#the-checks">The checks</a> &middot; <a href="#what-it-does-not-do">What it does not do</a> &middot; <a href="#limits">Limits</a> &middot; <a href="#not-yet-and-why">Not yet, and why</a> &middot; <a href="#what-is-tested">What is tested</a> &middot; <a href="#installation">Installation</a> &middot; <a href="#updates">Updates</a> &middot; <a href="#where-it-fits">Where it fits</a> &middot; <a href="#licence">Licence</a></p>

<p>
<a href="https://npuforge.org/docs/manual/configuration-audit/"><picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/tour/os-configaudit-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/tour/os-configaudit-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/tour/os-configaudit-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/tour/os-configaudit-narrow-light.svg">
  <img src="https://npuforge.org/readme/tour/os-configaudit-light.svg" alt="XGS: Configuration Audit in OPNsense on an XGS 3300, one tab after the other, and under each page what was measured: 0.46 s to hold the whole configuration against 26 checks. It is read, never changed; 14 of 14 faults planted in copies of a configuration were found, each of them once; 0.44 s for the night’s own run at 03:30, with a notice in OPNsense when something is new." width="100%">
</picture></a>
</p>

**Its page** on the second XGS 3300, one tab after the other, and under each what was measured. What each part of it
does, step by step: [the user guide](https://npuforge.org/docs/manual/configuration-audit/).

## What it does

**System: Configuration Audit** (XGS: Configuration Audit, order 63, when os-xgs-npu is installed), one
page:

- **the audit** - `/conf/config.xml` read, never written, under the shared lock OPNsense's own reader
  takes, and checked against [26 checks](#the-checks) in five groups: rules, NAT, administration, users
  and passwords, and - where os-xgs-npu is installed - two of its settings. The logic of each check is in
  `audit.py`; its weight, texts, link, thresholds and on/off in `checks.json`;
- **the score** - 100 less 15 points for each high finding, 5 for each medium and 1 for each low;
  information costs nothing, and the score never goes under 0;
- **each finding** - its check, the object it is about (a rule's or a port forward's uuid, an
  interface's key, a user's name) and a link to the OPNsense page that fixes it, with what the finding
  means and what to do;
- **who sees what** - the page has a privilege of its own, *System: Configuration Audit*; and a
  finding's object and link are shown only to a user who may open the page that fixes it, by OPNsense's
  own `ACL::isPageAccessible()` - the findings are a map of the firewall's weak points. The line under
  the cards names an interface facing outside the same way, only to a user who may open its page, and
  counts the rest. A finding itself - its check, severity and texts - goes to every user with the
  page's privilege: a user who may not open System: Access: Users still reads that an account has the
  factory password (U1), and on a firewall whose only account is root, that names it. Give the
  privilege only to those trusted with the users' page, or change the password first;
- **findings accepted** - Accept on a finding made on purpose (SSH on a management network, say) takes it
  out of the score and the cards and lists it under Accepted, with a description; deleting the row counts
  it again;
- **when it runs** - from the page (Run now, and after Settings' Apply), and once a night at 03:30 by
  `cron`, so the page opens on a fresh result. Settings turns the nightly run off;
- **the notice** - a high finding a run finds and the run before it did not is a notice in OPNsense's
  status, opening the page, until its X is pressed or the finding is fixed or accepted. It says one fixed
  sentence and nothing of the finding, and OPNsense shows it only to a user who may open the page;
- **the cards and tabs** - Score, High, Medium (with low and information), Last run; then Findings,
  Accepted and Settings: the nightly run, interfaces to count as facing outside besides those found, and
  the age at which a password is shown as old (365 days). Findings and Accepted each say in one line what
  they show; how a finding is scored and shown, and what accepting one does, are in the full help, the
  switch at the end of that line. An empty grid says why: nothing open after a run, nothing accepted.
  A delete in Accepted reads the cards and Findings again, so the finding is shown open without a Refresh.

Nothing in what the audit shows, keeps or logs is a password hash, a key, an API secret, a TOTP seed, a
description or an address. The hashes go to `pwcheck.php` on its standard input - never on a command
line, where `ps` would show them - and come back as `factory` or `not`. The result is kept in
`/var/db/os-configaudit` (0750, root's), and the system log gets one line a run, of counts: in
**System: Log Files: General**, as `cfgcheck`, the line beginning "Configuration Audit: score".

## The checks

An interface **faces outside** when it is enabled and takes its address from a provider - DHCP, PPP,
PPPoE, PPTP, L2TP; DHCPv6, SLAAC, PPPoEv6, 6rd, 6to4 - or has a gateway: one chosen on the interface
itself, or one of *System: Gateways: Configuration* marked **Upstream Gateway**, which is where the setup
wizard writes the gateway of a WAN with a fixed address. Settings adds others that are enabled, which
every check but R4 counts. Weights: H 15, M 5, L 1, I 0.

| id | finding | weight | page |
|---|---|---|---|
| R1 | a pass rule from anywhere to anything, every port, on an outside interface (a floating one, a group holding one, "every interface but" included) | H | the rule, by its uuid (`/ui/firewall/filter#search=uuid`) |
| R2 | a rule from anywhere, on an outside interface, to the firewall itself on the web GUI's or SSH's port, where that one listens: to This Firewall or one of its addresses, or to a destination holding its address on that interface - any, an alias of everything, the interface's network | H | the rule |
| R3 | rules of the old kind still in the configuration, counted | I | `/ui/firewall/migration` |
| R4 | an interface facing outside by its address type or gateway - not one added in Settings, whose VPN peers or hosts often have private addresses - without Block private networks or Block bogon networks | L | the interface |
| N1 | a port forward from an outside interface to the firewall's own web GUI or SSH, at an address where it listens | H | the forward, in Destination NAT |
| N2 | a port forward whose filter rule is Pass - no rule is consulted | M | the same |
| N3 | a port forward from anywhere to an inside host's SSH, Telnet, Windows file sharing, Remote Desktop or VNC | M | the same |
| N4 | one-to-one NAT on an outside interface | I | the rule, in One-to-One NAT |
| M1 | the anti-lockout rule on an outside interface: OPNsense's own choice of its interface, reproduced | H | Firewall: Settings: Advanced |
| M2 | the web GUI over plain HTTP | M | System: Settings: Administration |
| M3 | the web GUI listening on every interface, with one facing outside | L | the same |
| M4 | the DNS rebind check or the HTTP_REFERER enforcement off | L | the same |
| M5 | SSH lets root log in | M | the same |
| M6 | SSH takes passwords | M | the same |
| M7 | SSH listening on every interface | L | the same |
| M8 | the console menu without its password | L | the same |
| U1 | a user still on the factory password, by PHP's `password_verify` | H | System: Access: Users |
| U2 | a password hash of a kind OPNsense does not make: not Argon2id, its own since 26.7.5, nor bcrypt, its own before, nor SHA-512 crypt, for a password policy that asks for it | M | the same |
| U3 | no password policy, or one with no minimum length | L | System: Access: Servers |
| U4 | an administrator (`page-all`, of their own or by a group) without a TOTP seed, or a web GUI that logs in through a server asking no code - the Local Database beside a TOTP server included, as OPNsense takes the first server that accepts | M | System: Access: Users |
| U5 | a user who can log in over SSH - root with root's login on, or an administrator with a shell, as sshd lets in the group wheel alone - with no key, while SSH takes passwords and the login list takes a password alone | L | the same |
| U6 | a DSA key, or an RSA key under 2048 bits, read from the key's own encoding | M | the same |
| U7 | a password set longer ago than Settings' age (when OPNsense recorded it) | I | the same |
| U8 | API keys of root, or of a user disabled or expired | L | the same |
| X1 | (os-xgs-npu) the Intrusion Detection seeing only how connections start, as `configctl xgs status` says | M | XGS: Settings |
| X2 | (os-xgs-npu) Count hardware traffic in pf off | I | XGS: Settings |

Each flag is read as OPNsense reads it: `isset()` flags are on when present, empty or not, so
`<disableconsolemenu/>` protects the console; `!empty()` flags are off when empty or 0, so an empty
`<blockpriv/>` blocks nothing. The web GUI is over HTTPS where its protocol is `https` and over plain
HTTP with any other or none. A user belongs to a group by the group's member list alone, and the web
GUI, SSH and the console log in through the same list of servers (System: Settings: Administration,
Authentication), each tried in its order until one accepts.

## What it does not do

- **It changes nothing.** The audit never writes `config.xml`, starts or stops nothing, and changes no
  traffic. What the page saves - Settings and the findings accepted - is the plugin's own section,
  through OPNsense's model, as every plugin's settings are.
- **It guesses no password.** A hash says its kind and, through `password_verify`, whether it is the
  factory password; not a password's length or strength. Nothing else is tried against it.
- **It does not fix.** Each finding links to the page where the owner fixes it.
- **It sends nothing anywhere.** No finding leaves the firewall.

## Limits

- **The configuration, not the running firewall.** Rules a plugin registers in its own hook, and
  OPNsense's automatic rules, are not in `config.xml` and are not judged - except the anti-lockout rule,
  whose interface OPNsense's own choice is reproduced for.
- **Each rule alone.** R1 and R2 judge a rule by itself, not the rule set's order: a pass rule that a
  rule before it narrows is still found. A rule with **Match local tag** is not judged: it takes what a
  port forward or another rule tagged, which the rule itself does not say. Rules of the old kind are
  counted (R3), not judged.
- **R2 and the firewall's other addresses.** A destination such as any holds the firewall's address on
  every interface. R2 counts the one on the outside interface the rule is on, which traffic from outside
  reaches with no route needed. The same rule also reaches the web GUI on an inside address - a LAN's
  global IPv6 address, say - where that address is routed to the firewall; R2 says so only when the rule
  names This Firewall or that address. A destination negated is not judged.
- **An address where neither listens.** With the web GUI and SSH on chosen interfaces, OPNsense binds them
  to the addresses of those and to loopback alone. A rule or a forward to another address of the firewall's
  on their port - a site published on 443, say - is no finding.
- **Aliases one level deep.** Host, network and port aliases are opened once, and one switched off holds
  nothing, as for OPNsense; URL tables, GeoIP and the like are not opened, and a rule naming one is not
  taken as open to everything - a finding missed rather than a false one.
- **Outside is a rule of thumb.** An interface with a static address and no gateway - none chosen on it,
  and none in *System: Gateways: Configuration* marked Upstream Gateway - is not counted as facing outside;
  Settings adds it. And a firewall behind another router, whose one interface has the upstream gateway, has
  that interface counted: what is found on it can be accepted.
- **The factory password costs a hash per user**, and a hash is made slow to check. On the second XGS 3300
  and the XGS 136 one of Argon2id, OPNsense's own since 26.7.5, takes 0.25 to 0.26 s, and one of bcrypt at
  cost 11 takes 0.11 to 0.12 s (PHP 8.5). So at most 400 users are tried in a run, for at most 90 s; where
  that was not all of them, those tried count and the page says how many they were: 372 of 600 on that 3300.
- **Objects are named by their keys**: an interface as `opt2`, a rule by its uuid; no description is
  read out.
- **Where each link lands.** A rule, a forward and a one-to-one rule are opened by their uuid as the
  page's search (`#search=`), which OPNsense's rule and NAT pages read and match against each rule's
  uuid, so the page shows that rule alone; System: Access: Users takes no search, so a user's finding
  opens the list of users.

## Not yet, and why

- **a plain OPNsense** - not installed on one yet.
- **the services of other plugins** - UPnP, SNMP and the like: each needs its plugin's model read.
- **a notice by mail** - through os-netreport's alerts; OPNsense's own notice is here.

## What is tested

Away from an appliance - the checks, first on 2026-11-19 and again on 2026-11-29 and 2026-11-30 on the
first part's code, and since then by the checks workflow at every change (the counts below are those of
2026-12-27), run under Python 3.14, PHP 8.5 and node 24 (pyflakes under Python 3.11):

- **the audit** - `tools/test-audit.py`, 223 checks on `tools/fixtures/config.xml`, a configuration in
  OPNsense 26.7.9's shape made clean (every address a documentation one, every hash, seed and key made
  up): clean, no finding and a score of 100; then each fault planted in a copy, found once under its check
  with its object and link and nothing else found - every check, and the cases that must not be found
  (the same rule on lan, out rather than in, a block rule, a source given or negated, one port, ICMP,
  every interface but wan, 22 with SSH off, the web GUI moved, Register rule, a limited source, a web
  server, no redirect, SHA-512 crypt, Argon2id, a seeded administrator, an expired one, RSA of 2048 bits,
  Ed25519, ECDSA, a password changed 100 days ago, a rule with a local tag to match, an alias or an added
  interface switched off); R2 for a destination of any, an alias of everything, wan's
  network or a network holding wan's address where the web GUI or SSH listens on wan, and not where it
  listens on lan alone or the destination holds no address of wan; R2 and N1 for an address of the
  firewall's own - wan's, another interface's, a virtual one, loopback's - where the web GUI or SSH
  listens, and not where it does not; a port written any, or 1 to 65535,
  as every port; the web GUI's login list read in its order - the Local Database or an LDAP server
  beside TOTP a password alone, TOTP and LDAP with TOTP alone a second factor, a name that is no server
  skipped; SSH by wheel - root only with root's login on, an administrator only with a shell, no
  administrator by the old groupname, system/ssh/group not read, TOTP alone asking SSH for the code
  too; R4 left out on an interface Settings adds, every other check not; which interfaces face outside,
  by their address, a gateway chosen on them or the setup wizard's; the anti-lockout switch where
  OPNsense 26.7 keeps it and where 27.1's beta does; OPNsense's natural order; ports, ranges, names and
  port aliases; RSA sizes from 1024 to 4096 bits; the factory password through PHP, in a bcrypt and an
  Argon2id hash made with a new salt; PHP missing or failing, and more users than the limit, said; PHP
  out of time, what it answered by then kept and how many users that was said; os-xgs-npu's status
  through a stand-in of `configctl`; the score,
  accepted findings, the nightly run off; the notice raised once for a new high finding, cleared by its
  X, by an acceptance and by a fix, raised again when it comes back, and kept when a run keeps its
  result in the middle of a page's reading; a run asked while another is going waiting for it, then
  reading the configuration itself; a run on a copy making no state and logging nothing; the
  configuration file not changed by a byte or in its time; and none of the 23 secret values,
  descriptions and addresses of a planted configuration, nor a hash's or a key's mark, in the answer,
  the result, the notice's file or the log;
- **the page's API** - `tools/test-mvc.php`, 42 checks with stand-ins of OPNsense's MVC and its ACL's own
  `urlMatch()`: the cards with no finding's object, and an interface facing outside named only where
  its page is open to the user; a finding's object and link only for a user who may open its page, a
  link only when it is a path on this firewall (not //another-host), and a finding left out whose object
  has a quote, an angle bracket or a line break; Run only by POST; Settings handing out and taking its
  general section alone; Accept taking an open finding of the last run the user may see, once; an
  accepted finding's dialog editing its description, never its check or object;
- **the notice** - `tools/test-status.php`, 9 checks: no notice without an unseen finding or without
  the plugin, the warning and its fixed sentence, the page it opens, its X;
- **the page's script** - `tools/test-page.js`, 55 checks under node with a stand-in jQuery: the cards
  before a reading, before any run, after one and when the answer cannot be read or the call for it
  failed; the interfaces facing
  outside, those hidden from the user counted; the notes; every value written as text, markup in one
  shown and never run; Accept asked first and not offered on a hidden object; no Copy on the accepted
  findings; a finding deleted from the accepted ones shown open again; the explanations behind the
  page's full help, and each empty grid saying why it is empty; Run; the audit switched off by the
  self-check said above the tabs;
- **the installation** - `tools/test-install.py`, 27 checks in a temporary root: every file laid down
  with its mode and taken away by the removal and by the package's, the menu at XGS 63 or under System,
  nothing copied with a syntax error, the compiled page thrown away and no other page's, nothing done by
  the package's removal in an upgrade;
- **how a release is laid down** (2026-12-27) - `tools/test-copy-files.py`, 41 checks: each file whole, by a
  rename, and none of them where the disk has no room for all; the release keys it holds and no other; and what
  the package's removal takes of a release installed over it;
- **the self-update** - `tools/test-self-update.py`, 67 checks, as os-blocklists has it, and a
  repository with no release said as none, not as a failure - only when GitHub's page of the latest
  release leads to this repository's list of releases itself; a redirect anywhere else or none, a 200 or
  no answer leave the missing manifest said as before;
- **the self-check** - `tools/test-selfcheck.py`, 19 checks: the audit's part passing on OPNsense 26.7's
  firewall model, and failing where the rules or the port forwards are no longer where the audit reads
  them or `pwcheck.php` takes a hash made up for it for the factory password's; no answer, and nothing
  switched, where `pwcheck.php` gives none or the model cannot be read for want of memory; nothing audited
  while the part is off, the page given the last findings and why there are no newer; and
  `tools/test-selfcheck-core.py`, 262 checks of the self-check's common part, written here by os-xgs-npu's
  self-check kit;
- **the strings** - `tools/check-strings.py`: each of the 128 strings the GUI shows is in `source.json`,
  and all 128 have their Arabic in opnsense-arabic;
- **the rest** - every installed file removed by the uninstaller (`tools/check-uninstall.sh`), the map of
  the checks' texts current (`tools/gen-data-strings.py --check`), `php -l`, `py_compile` and pyflakes,
  `sh -n`, `node --check`, XML and JSON, nothing private, no Arabic in the code, the copyright line, and
  the page kit (kit).

On the appliances, before this code: a prototype of these checks ran on the second XGS
3300 and the XGS 136 (OPNsense 26.7.9_1, 2026-11-18): it read `config.xml` in 0.16 to 0.20 s and left it
as it was (its checksum and the number of its backups), its output held no hash and no key, and in a
copy of each configuration with eight faults planted it found each once.

On the appliances, this plugin - the second XGS 3300 and the XGS 136, both on OPNsense 26.7.9_1 with
os-xgs-npu 0.2.0-alpha.1.3. Each time it was installed as an owner installs it: the tree copied to the
box and `install/install.sh` run, on a box with no copy of the plugin and no settings of it in
`config.xml`. Each box was put back afterwards
and os-xgs-npu's own check passed on it (10 passed, 0 failed and 1 that does not apply to the box on the
3300; 15, 0 and 1 on the 136).

- **2026-11-21, an earlier version** (install, Run now, the copies, the notice, two runs at once, a
  limited user, Settings, the links, Accept, the night's run, removal and the package): two faults found
  and fixed here. The run's line in the system log was filed under System: Log Files: Audit, because
  syslog-ng's audit and config filters match the program name configaudit; it is now filed under `cfgcheck` in the
  general log. And `pkg delete` printed 15 `unlinkat` lines, because the package's own removal took away
  its directories before pkg did; it now leaves them to pkg. Both points passed again after the fix.
- **2026-11-29 and 2026-11-30** - on 2026-11-29 on both boxes, a version that differs from this code
  only in the self-update's answer when there is no release; then a version that differs from this code
  only in how the self-update reads GitHub's redirect, stricter since (above), on 2026-11-29 on the 3300
  and on 2026-11-30 on the 136. Every point as expected in both rounds:
  - **install** - `install.sh` ended 0 in 2.6 to 3.8 s; the page at XGS > Configuration Audit, order 63;
    23 of 23 files, the state's directory 0750; "not run yet"; no notice; `config.xml` unchanged;
  - **Run now** - 0.45 to 0.46 s. The 3300: score 71, 7 findings - U1 root (high); M5, U4 root (medium); R4 wan,
    M3, M7, U3 (low). The 136: score 72, 7 findings - U1 root (high); M5, U4 root (medium); R4 wan, M3,
    U3 (low); R3, one rule of the old kind (info). No R1, R2 or U5, the same findings as the earlier
    version's run on 2026-11-21 and as the prototype's, and `config.xml` unchanged by the byte and in its
    time;
  - **copies with faults planted** - the prototype's eight faults and six more cases, each in a copy, then
    all of them in one copy: each found once, nothing else new; the live state unchanged;
  - **the notice** - after the first run, a warning in OPNsense's status opening the page; gone after
    its X, not raised again by a second run;
  - **two runs at once** - five rounds, each reading the right notice; two runs asked together ended
    0.43 to 0.45 s apart; a run asked while the lock was held answered after 3.95 to 3.97 s, the last
    result untouched;
  - **a limited user** - one with this page's privilege alone saw all 7 findings with 3 objects and every
    link hidden, and the line "Interfaces facing outside: 1 hidden."; given System: Interfaces as well,
    R4's object wan and its link appeared. The user was deleted afterwards: not in `config.xml`, no
    account, no home;
  - **Settings** - an interface added as facing outside listed and counted so, with no R4 for it, and R1
    and R2 found on it in a copy; then put back;
  - **the links, read on the box** - 177 or 178 privileges read; each finding's page and each check's
    page (7 and 11) there with the privileges that open it, R3's `/ui/firewall/migration` by page-all
    alone; none not as expected;
  - **Accept** - M5 accepted: the score 71 to 76 (72 to 77 on the 136), medium 2 to 1, accepted 0 to 1;
    deleted from the accepted ones: the score as before and M5 open again;
  - **the night's run** - cron's 03:30 line run by hand gave a nightly result in 0.44 to 0.45 s; with
    the switch off it answered skipped and kept nothing. The 03:30 run itself was read the morning after,
    for the versions installed then, on 2026-11-21 and 2026-11-29 (score 71 on the 3300, 72 on the 136);
  - **the page compiled** (the second round) - `index.volt` and its credit compiled by OPNsense's Volt;
    the installed page, `source.json` and `self-update.py` the same as the tree then; the page without a
    login sends to the login (302);
  - **the self-update with no release** (the second round) - `self-update.py check` answered status
    none, "no release is published yet", exit 0, in 0.96 s (3300) and 5.85 s (136); `config.xml`
    unchanged;
  - **removal** - `uninstall.sh` ended 0 in 2.2 to 2.3 s, nothing of the plugin left, configd and cron
    clean, its settings kept in `config.xml`;
  - **the package** - built on the box (39362 and 39364 bytes), `pkg add` ended 0 with the files and menu
    as the tree and one run, `pkg delete` ended 0 with nothing left and no `unlinkat` line, the firmware's
    list of plugins naming it and then not.
- **2026-12-28**, both on OPNsense 26.7.11 - 1.0.4's audit and this code's, one after the other:
  - **each box's own configuration** - the same with both: score 71 on the 3300 and 72 on the 136, and
    `config.xml` unchanged;
  - **a password hashed by OPNsense's own code**, in a copy: U2 with 1.0.4, and none with this code;
  - **a WAN with a fixed address as the setup wizard writes it**, in a copy: 1.0.4 has no interface facing
    outside and finds nothing on it; with this code wan faces outside, and a rule open to everything there
    is R1;
  - **a rule to wan's own address on the web GUI's port**, in a copy: R2 with 1.0.4 wherever the web GUI
    listens; with this code only where it listens on wan;
  - **a rule with Match local tag**, in a copy: R1 with 1.0.4, and none with this code;
  - **600 users, the first with the factory password**, in a copy, on the 3300: 1.0.4 checks nobody's when
    its 90 s are over; this code has U1 for that user and says that 372 were checked;
  - **the page in a browser**, on the 3300 - Run now gives the score, 7 findings and 0.46 s; a call that
    fails gives one red card, "Its result could not be read.", where 1.0.4 drew "undefined / 100" in green.

- 2026-12-30, 1.0.5 on OPNsense 26.7.11, in a browser signed in to the GUI:
  - **each link**, on the second XGS 3300 - the ten pages behind the 26 checks open, each the page its check
    names, with no error in the browser; the interface's page opens on the interface found, with both of its
    boxes on it; a rule, a port forward and a one-to-one rule, each opened by its uuid, are the only one in
    their list;
  - **the page in the light and in the dark look**, on the XGS 136 - 7 findings, 72 of 100, every text
    readable in both.

Not tested, and why:

- **a plain OPNsense** - install and removal on one: the lab's plain OPNsense virtual machine was not
  running, and starting it needs administrator rights on the lab's PC, which these runs did not have;
- **an update from the buttons of XGS: Updates** - 1.0.0 was the first release, and 1.0.1 to 1.0.3 have
  followed it; os-xgs-npu lists this plugin on its *Plugins* tab since 0.2.0-alpha.2. The update to
  1.0.2 ran on the second XGS 3300 on 2026-12-21 through the tab's own runner, `plugins.py update
  os-configaudit`, called from a shell
  ([os-xgs-npu#1409](https://github.com/AbdelmonemAwad/os-xgs-npu/issues/1409): two updates started a
  moment apart ran at once, three of that evening's seven installs failed at the first try and each
  updated at the next; since os-xgs-npu#1410, released in 0.2.0-alpha.5, the second is answered `busy`);
  from the page's Update button it was not tried;
- **the self-update's reading of a repository with no release, on a box** - its stricter reading of
  GitHub's redirect came after the rounds above: it ran in its suite, and read GitHub's page of the latest
  release once, before this repository's first release, both away from an appliance. With releases
  published that case no longer comes up here; the self-update itself ran on the second XGS 3300 in the
  update to 1.0.2 (above);
- **the switch to turn it off** - there is none beside the night's run, which was turned off and on
  again (above).

## Installation

It is not in the OPNsense plugin repository, so there is no `pkg install os-configaudit`. Its releases,
each with its package, are under [Releases](https://github.com/AbdelmonemAwad/os-configaudit/releases).

**From a checkout** of this repository, on the firewall, as root:

```sh
sh install/install.sh
```

It checks the PHP with `php -l` and the Python with `py_compile` before anything is copied, copies
`src/` onto `/usr/local`, puts the page in the menu (`place-menu.sh`: XGS with os-xgs-npu, System
without), and tells configd and cron. Nothing is run until the page's Run now or the night's run. Safe to
run again: the settings in config.xml are kept, and where the disk has no room for the new files, the
ones before stay as they were. No package is needed beside it: Python and PHP are
OPNsense's own.

`sh install/uninstall.sh` removes its files, its notice, its nightly run, its menu entry, the page as PHP
compiled it and its state. The settings stay in config.xml.

**From a package**, attached to each release: `tools/make-package.sh` builds it on a firewall, and
`release.yml` in a FreeBSD virtual machine for each release, as os-blocklists does.

## Updates

As os-blocklists: taken by hand, to this repository's **releases** - from **XGS: Updates**, its
*Plugins* tab, where an os-xgs-npu that lists this plugin is installed (0.2.0-alpha.2 or later), or by
running `/usr/local/opnsense/scripts/configaudit/self-update.py` (`check` to ask). A release is installed only
as signed with the project's release key (`release.json` and its Ed25519 signature, the public key in `release-keys/`),
only forward, by the `install/install.sh` it carries. No cron entry runs it. Where no release is
published, a check says "no release is published yet" (status `none`), not a failure.

## Where it fits

It is one part of the [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) project, which puts OPNsense on Sophos XGS hardware, and works the way its other plugins do: changes by pull request, a release installed from **XGS: Updates**, its Arabic in [opnsense-arabic](https://github.com/AbdelmonemAwad/opnsense-arabic)'s catalogue. It installs the same on a plain OPNsense, where the two checks of os-xgs-npu's settings are left out and the page says so.

<!-- selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json -->

## Self-check

At boot, after every update of OPNsense and after every install or update of the plugin, Configuration Audit looks at
what it relies on in OPNsense as it is on this firewall now: the files, classes, methods, configd actions and
templates its `contract.json` names, and what its own checks read (`configctl configaudit selfcheck` runs it by
hand). Where something of a part no longer holds, that part alone is switched off - the rest of the plugin
and the traffic go on - and OPNsense's status, the bell in its header, names it, where it is in use, until a
later check passes again: within the hour, at the next boot or after the next update. Each part in use that is
switched off is an error line in the system log under `cfgcheck`, which os-xgs-npu's problem reporter sends,
keeps or leaves as its owner chose.

| Part | Switched off | What it looks at |
|---|---|---|
| Audit | No audit is run, nightly or from the page, which says why above its tabs: an audit that no longer reads where OPNsense keeps its rules would report a configuration clean that is not. The last findings stay on the page, dated. | OPNsense's firewall model still keeping the rules and one-to-one NAT where the audit reads them in config.xml, and OPNsense's own password check, which the audit's factory passwords use. |

What cannot be looked at for a while - a library of PHP's or Python's left out in the middle of an
update, the firewall short of memory or room - is no failure: every part stays as it is, on or off,
a line in the system log says so, and the next hour looks again. What still fails after three hours of that,
with the library still left out, has failed.

The self-checks of all the plugins installed look one after another, so that they do not load the firewall
together; one that has waited half an hour for its turn looks all the same. The record of the
last one is `/var/db/os-configaudit/selfcheck.json`. It cannot see what no file and no command shows: how OPNsense
behaves with real traffic.

<!-- selfcheck: end -->

## Licence

BSD 2-Clause - see [LICENSE](LICENSE).
