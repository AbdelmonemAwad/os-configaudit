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
"""Make the page's map of each check's texts and each group's name from checks.json, and say when it
is not current.

The page translates through lang._() like every other part of OPNsense, and lang._() resolves at the
template's compile time against a literal. The checks' titles and advice are a data file's, so
index.volt carries a map from each check to its texts passed through lang._(); every text has to be
listed, and a check added to checks.json and not to the map would come out in English on an Arabic
page with nothing to say so. So the map is made from the file here, as os-appcontrol makes its
category map, and each text is in source.json, its Arabic in opnsense-arabic (tools/check-strings.py).

    tools/gen-data-strings.py           write the map and add the texts source.json lacks
    tools/gen-data-strings.py --check   change nothing; exit 1 when the map or source.json is not current
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(HERE, 'src', 'opnsense', 'scripts', 'configaudit')
VIEW = os.path.join(HERE, 'src', 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'ConfigAudit', 'index.volt')
SOURCE = os.path.join(SCRIPTS, 'i18n', 'ui', 'source.json')
BEGIN = '        /* CA-CHECKS-BEGIN */'
END = '        /* CA-CHECKS-END */'


def data():
    with open(os.path.join(SCRIPTS, 'checks.json'), encoding='utf-8') as handle:
        return json.load(handle)


def quoted(value):
    """A JavaScript and Volt single-quoted literal: a backslash and an apostrophe escaped once."""
    return value.replace('\\', '\\\\').replace("'", "\\'")


def lang(value):
    return "\"{{ lang._('%s') }}\"" % quoted(value)


def block(found):
    lines = [BEGIN,
             '        /* Each check\'s texts and each group\'s name as the page shows them, the English as',
             '           checks.json writes it - this map is made from checks.json by tools/gen-data-strings.py,',
             '           which checks it is current. */',
             '        const check_text = {']
    checks = found['checks']
    for i, check in enumerate(checks):
        lines.append("            '%s': {'title': %s, 'advice': %s}%s"
                     % (check['id'], lang(check['title']), lang(check['advice']), ',' if i < len(checks) - 1 else ''))
    lines.append('        };')
    lines.append('        const group_text = {')
    groups = list(found['groups'].items())
    for i, (key, name) in enumerate(groups):
        lines.append("            '%s': %s%s" % (key, lang(name), ',' if i < len(groups) - 1 else ''))
    lines.append('        };')
    lines.append(END)
    return '\n'.join(lines)


def strings(found):
    out = []
    for check in found['checks']:
        out += [check['title'], check['advice']]
    return out + list(found['groups'].values())


def main(argv):
    check = '--check' in argv
    found = data()
    with open(VIEW, encoding='utf-8') as handle:
        text = handle.read()
    if BEGIN not in text or END not in text:
        print('index.volt has no %s ... %s block' % (BEGIN.strip(), END.strip()))
        return 1
    start = text.index(BEGIN)
    finish = text.index(END) + len(END)
    updated = text[:start] + block(found) + text[finish:]
    with open(SOURCE, encoding='utf-8') as handle:
        source = json.load(handle)
    missing = [s for s in strings(found) if s not in source]
    if check:
        problems = 0
        if updated != text:
            print('the map of the checks\' texts in index.volt is not current: run tools/gen-data-strings.py')
            problems += 1
        for value in missing:
            print('not in source.json: %s' % value)
            problems += 1
        if not problems:
            print('checks: %d, groups: %d, all in the map and in source.json'
                  % (len(found['checks']), len(found['groups'])))
        return 1 if problems else 0
    if updated != text:
        with open(VIEW, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(updated)
        print('map written: %d checks, %d groups' % (len(found['checks']), len(found['groups'])))
    if missing:
        with open(SOURCE, 'w', encoding='utf-8', newline='\n') as handle:
            json.dump(sorted(set(source) | set(missing)), handle, ensure_ascii=False, indent=1)
            handle.write('\n')
        print('added to source.json: %d' % len(missing))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
