#!/usr/bin/env node
/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-configaudit (https://github.com/AbdelmonemAwad/os-configaudit). These lines bind every
 * copy of this file and every work made from it or from any part of it, whole or in excerpt: a
 * port, a translation into any human or programming language, a rewording, a restructuring or a
 * rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 * produces with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 *
 * The page's script (views/OPNsense/ConfigAudit/index.volt), run under node: taken out of the
 * template as OPNsense would compile it in English - each lang._('...') the English it stands for -
 * and run against a small stand-in of jQuery that builds elements and writes them out as HTML, with
 * stand-ins for OPNsense's own page functions (ajaxGet, ajaxCall, UIBootgrid, BootstrapDialog,
 * mapDataToFormUI, saveFormToEndpoint).
 *
 * What is checked: the four cards before a reading, before any run, after one with a high finding,
 * with medium and low only, clean, and when the answer cannot be read or the call for it failed; the interfaces facing outside
 * (those hidden from the user counted) and what could not be checked, said under them; the line about
 * os-xgs-npu; the grids' formatters - a finding's texts from the map, its object, a hidden one, a
 * count, a link made only of what the API
 * gave and every value written as text, so markup in one is shown and never run; Accept, asked
 * first, then sent with the finding's check and object as they are, and not offered on a finding
 * whose object is hidden; no Copy on the accepted findings; Run. And the page's standard (2026-11-22): the
 * line that says Findings is empty after a run - not before one, not with a finding open, not when the
 * answer cannot be read - and the one that says Accepted is empty, from each load of its own grid (none,
 * a search that found none, a row, none again, a call that failed); each tab's explanation a help block,
 * hidden until full help is on, with the tab's own switch.
 *
 *   node tools/test-page.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.dirname(__dirname);
const VOLT = path.join(ROOT, 'src/opnsense/mvc/app/views/OPNsense/ConfigAudit/index.volt');

let failed = 0;
let checks = 0;

function check(name, got, want) {
    checks++;
    const ok = JSON.stringify(got) === JSON.stringify(want);
    if (!ok) {
        failed++;
        console.log('FAIL ' + name + ' - got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want));
    } else {
        console.log('ok   ' + name);
    }
}

/* --- the script, as the template compiles it in English --------------------------------------------- */

const volt = fs.readFileSync(VOLT, 'utf8');
/* the switch of full help has a test of its own: test-help.js */
let script = volt.split('<script>')[1].split('</script>')[0].replace('full_help();', '').replace(/\{#[\s\S]*?#\}/g, '');
const BS = String.fromCharCode(92);
/* Volt escapes what lang._() gives as HTML: an apostrophe comes out as &#039; - so does this */
script = script.replace(/\{\{\s*lang\._\('((?:[^'\\]|\\.)*)'\)\s*\}\}/g, function (all, text) {
    return text.split(BS + "'").join('&#039;').split('"').join('&quot;');
});
check('the script: no Volt left in it once compiled', script.indexOf('{{'), -1);

/* --- a small jQuery ---------------------------------------------------------------------------------- */

function escape(text) {
    return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function unescape(text) {
    return String(text).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#039;/g, "'")
        .replace(/&amp;/g, '&');
}

class Node {
    constructor(tag, classes) {
        this.tag = tag;
        this.attrs = {};
        this.classes = classes ? classes.split(/\s+/).filter(Boolean) : [];
        this.children = [];
        this.raw = null;
        this.shown = true;
        this.props = {};
        this.handlers = {};
    }

    get text() {
        if (this.raw !== null) {
            /* a textarea's content is text, markup and all, as a browser parses it */
            return unescape(this.tag === 'textarea' ? this.raw : this.raw.split(/<[^>]*>/).join(''));
        }
        return this.children.map(c => (typeof c === 'string' ? c : c.text)).join('');
    }

    get inner() {
        if (this.raw !== null) {
            return this.raw;
        }
        return this.children.map(c => (typeof c === 'string' ? escape(c) : c.outer)).join('');
    }

    get outer() {
        let attrs = '';
        if (this.classes.length) {
            attrs += ' class="' + escape(this.classes.join(' ')) + '"';
        }
        for (const [k, v] of Object.entries(this.attrs)) {
            attrs += ' ' + k + '="' + escape(v) + '"';
        }
        return '<' + this.tag + attrs + '>' + this.inner + '</' + this.tag + '>';
    }
}

const byId = {};

function element(id) {
    return (byId[id] = byId[id] || new Node('div'));
}

function wrap(nodes) {
    const w = {
        nodes: nodes,
        addClass(c) {
            nodes.forEach(n => String(c).split(/\s+/).filter(Boolean).forEach(x => n.classes.includes(x) || n.classes.push(x)));
            return w;
        },
        removeClass(c) {
            nodes.forEach(n => (n.classes = n.classes.filter(x => !String(c).split(/\s+/).includes(x))));
            return w;
        },
        append(child) {
            nodes.forEach(n => {
                n.raw = null;
                (child && child.nodes ? child.nodes : [child]).forEach(c => n.children.push(c));
            });
            return w;
        },
        empty() {
            nodes.forEach(n => {
                n.children = [];
                n.raw = null;
            });
            return w;
        },
        text(value) {
            if (value === undefined) {
                return nodes.map(n => n.text).join('');
            }
            nodes.forEach(n => {
                n.raw = null;
                n.children = [String(value)];
            });
            return w;
        },
        html(value) {
            if (value === undefined) {
                return nodes.length ? nodes[0].inner : '';
            }
            nodes.forEach(n => {
                n.children = [];
                n.raw = String(value);
            });
            return w;
        },
        attr(name, value) {
            if (value === undefined) {
                return nodes.length ? nodes[0].attrs[name] : undefined;
            }
            nodes.forEach(n => (n.attrs[name] = String(value)));
            return w;
        },
        prop(name, value) {
            if (name === 'outerHTML') {
                return nodes.length ? nodes[0].outer : '';
            }
            if (value === undefined) {
                return nodes.length ? nodes[0].props[name] : undefined;
            }
            nodes.forEach(n => (n.props[name] = value));
            return w;
        },
        toggle(on) {
            nodes.forEach(n => (n.shown = !!on));
            return w;
        },
        show() {
            return w.toggle(true);
        },
        hide() {
            return w.toggle(false);
        },
        click(fn) {
            nodes.forEach(n => (n.handlers.click = fn));
            return w;
        },
        on(event, fn) {
            nodes.forEach(n => (n.handlers[event] = fn));
            return w;
        },
        tab() {
            return w;
        },
        selectpicker() {
            return w;
        },
        UIBootgrid(options) {
            nodes.forEach(n => (n.grid = options));
            return w;
        },
        bootgrid(what) {
            nodes.forEach(n => (n.reloads = (n.reloads || 0) + (what === 'reload' ? 1 : 0)));
            return w;
        }
    };
    return w;
}

let ready = null;

function $(what) {
    if (typeof what === 'function') {
        ready = what;
        return;
    }
    if (what && what.nodes) {
        return what;
    }
    if (what && what.tagName) {
        return wrap([what.node]);
    }
    if (what === document) {
        return {ready: fn => (ready = fn)};
    }
    const made = /^<(\w+)(?:\s+class="([^"]*)")?\s*\/?>$/.exec(String(what));
    if (made) {
        return wrap([new Node(made[1], made[2])]);
    }
    if (/^#[\w-]+$/.test(String(what))) {
        return wrap([element(String(what).slice(1))]);
    }
    return wrap([]);
}
$.each = function (list, fn) {
    if (Array.isArray(list)) {
        list.forEach((v, i) => fn(i, v));
    } else {
        Object.keys(list || {}).forEach(k => fn(k, list[k]));
    }
};

const asked = [];
const answers = {};
const dialogs = [];
const document = {};
const window = {location: {hash: ''}};
const history = {pushState() {}};
const BootstrapDialog = {
    TYPE_WARNING: 'warning',
    confirm(options) {
        dialogs.push(options);
    }
};

function ajaxGet(url, data, callback) {
    asked.push(['GET', url, data]);
    callback(answers[url]);
}

function ajaxCall(url, data, callback) {
    asked.push(['POST', url, data]);
    callback(answers[url]);
}

function mapDataToFormUI() {
    return {done: fn => fn()};
}

function saveFormToEndpoint(url, form, callback) {
    asked.push(['SAVE', url, form]);
    callback();
}

/* --- the page, run ----------------------------------------------------------------------------------- */

new Function('$', 'document', 'window', 'history', 'BootstrapDialog', 'ajaxGet', 'ajaxCall', 'mapDataToFormUI',
    'saveFormToEndpoint', script)($, document, window, history, BootstrapDialog, ajaxGet, ajaxCall, mapDataToFormUI,
    saveFormToEndpoint);
check('the script waits for the document', typeof ready, 'function');

function cards() {
    return element('ca-cards').children.map(c => ({
        cls: c.classes.filter(x => x !== 'xgs-card').join(' '),
        key: c.children[1].text,
        value: c.children[2].text,
        sub: c.children[3].text
    }));
}

answers['/api/configaudit/service/status'] = undefined;
ready();
check('before any answer: the cards of an answer that cannot be read', cards().map(c => [c.cls, c.value]),
    [['bad', 'Its result could not be read.']]);
const findingsGrid = element('grid-findings').grid;
const acceptedGrid = element('grid-accepted').grid;
check('the grids: their searches', [findingsGrid.search, acceptedGrid.search],
    ['/api/configaudit/service/search_findings', '/api/configaudit/settings/search_accepted']);

function status(data) {
    answers['/api/configaudit/service/status'] = data;
    element('refreshAct').handlers.click();
}

status({status: 'none', nightly: true, xgs: false});
check('before any run: grey cards, not run yet, the nightly run', cards(), [
    {cls: '', key: 'Score', value: '-', sub: 'not run yet'},
    {cls: '', key: 'High', value: '-', sub: ' '},
    {cls: '', key: 'Medium', value: '-', sub: ' '},
    {cls: '', key: 'Last run', value: '-', sub: 'nightly at 03:30'}]);
check('before any run: the note to run it shown; without os-xgs-npu said', [element('ca-none').shown,
    element('ca-alone').shown, element('ca-xgs').shown], [true, true, false]);

const run = {
    status: 'ok', nightly: false, xgs: true, time: 1795000000, seconds: 0.21, trigger: 'now', score: 79,
    counts: {high: 1, medium: 1, low: 1, info: 2}, accepted: 1, users: 1, outside: ['wan', 'opt2'], outside_hidden: 0,
    notes: [{code: 'php', count: 0}, {code: 'verify_limit', count: 400}, {code: 'unknown', count: 0}]
};
status(run);
const shown = cards();
check('a run with a high finding: the score red, its sub-line the open and the accepted',
    [shown[0].cls, shown[0].value, shown[0].sub], ['bad', '\u206679 / 100\u2069', '5 open · 1 accepted']);
check('a run with a high finding: High red, Medium amber with low and info', [shown[1].cls, shown[1].value, shown[1].sub,
    shown[2].cls, shown[2].value, shown[2].sub], ['bad', '1', '15 points each', 'warn', '1', 'Low 1 · Info 2']);
check('the last run: its seconds and the nightly run off', shown[3].sub, (0.21).toLocaleString() + ' s · nightly run off');
check('the interfaces facing outside', element('ca-outside').text, 'Interfaces facing outside: \u2068wan, opt2\u2069.');
check('what could not be checked, said; a note not known left out', element('ca-notes').children.map(n => n.text),
    ['The factory password was not checked: PHP did not answer.',
        'The factory password was checked for the first 400 users only.']);
check('with os-xgs-npu: said', [element('ca-xgs').shown, element('ca-alone').shown, element('ca-none').shown],
    [true, false, false]);
status(Object.assign({}, run, {outside: ['wan'], outside_hidden: 1}));
check('an interface facing outside whose page the user may not open: counted, not named', element('ca-outside').text,
    'Interfaces facing outside: \u2068wan, ' + (1).toLocaleString() + ' hidden\u2069.');
status(Object.assign({}, run, {outside: [], outside_hidden: 2}));
check('every interface facing outside hidden: counted, not "none"', element('ca-outside').text,
    'Interfaces facing outside: \u2068' + (2).toLocaleString() + ' hidden\u2069.');
status(Object.assign({}, run, {score: 94, counts: {high: 0, medium: 1, low: 1, info: 0}, notes: []}));
check('medium and low only: the score amber, High green', cards().map(c => c.cls), ['warn', 'ok', 'warn', '']);
status(Object.assign({}, run, {score: 100, counts: {high: 0, medium: 0, low: 0, info: 1}, outside: []}));
check('nothing that costs points: the score green; no interface outside said', [cards().map(c => c.cls),
    element('ca-outside').text], [['ok', 'ok', '', ''], 'Interfaces facing outside: none.']);
const CLEAN = 'No finding is open: every check passed, or what it found is accepted.';
const clean = () => (element('ca-clean').shown ? element('ca-clean').text : null);
check('a finding open, informational only: Findings not said to be empty', clean(), null);
status(Object.assign({}, run, {score: 100, counts: {high: 0, medium: 0, low: 0, info: 0}}));
check('nothing open after a run: Findings said to be empty, and why', clean(), CLEAN);
status({status: 'none', nightly: true, xgs: false});
check('... not before any run, where the note to run it is shown', [clean(), element('ca-none').shown], [null, true]);
status(Object.assign({}, run, {score: 100, counts: {high: 0, medium: 0, low: 0, info: 0}}));
status({status: 'error'});
check('... nor when the answer cannot be read', clean(), null);
status({status: 'error'});
check('an answer that cannot be read: one red card', cards().map(c => [c.cls, c.value]), [['bad', 'Its result could not be read.']]);
/* a call that failed is no result: OPNsense's ajaxGet hands {}, or the JSON the refusal came with, and its ajaxCall
   the request itself, whose status is a number */
const UNREAD = [[['bad', 'Its result could not be read.']], null, false];
const nothing = {readyState: 0, status: 0, statusText: 'error'};
for (const [how, answer] of [['with no body', {}], ['refused, with a body of its own', {status: 403, message: 'Forbidden'}],
    ['handed over as the request itself', nothing]]) {
    status(Object.assign({}, run, {score: 100, counts: {high: 0, medium: 0, low: 0, info: 0}}));
    status(answer);
    check('a call that failed, ' + how + ': the same card, no score, and nothing said to be checked',
        [cards().map(c => [c.cls, c.value]), clean(), element('ca-none').shown], UNREAD);
}

/* Accepted empty: from each load of its own grid - after a delete too */
const NONE_ACCEPTED = 'No finding is accepted: Accept on a finding in Findings puts it here.';
check('Accepted empty: none, a search, a row, none again, a failed call',
    [['', {rows: []}], ['fw_', {rows: []}], ['', {rows: [{}]}], ['', {rows: []}], ['', {status: 'failed'}]].map(([phrase, answer]) => {
        acceptedGrid.options.requestHandler({searchPhrase: phrase});
        acceptedGrid.options.responseHandler(answer);
        return element('ca-accepted-empty').shown ? element('ca-accepted-empty').text : null;
    }), [NONE_ACCEPTED, null, null, NONE_ACCEPTED, null]);

/* a delete in Accepted (fewer rows than its last load): the status and Findings read again, Accepted not */
const acceptedLoad = rows => {
    asked.length = 0;
    const before = [element('grid-findings').reloads || 0, element('grid-accepted').reloads || 0];
    acceptedGrid.options.requestHandler({searchPhrase: ''});
    acceptedGrid.options.responseHandler({rows: rows, total: rows.length});
    return [asked.filter(a => a[1] === '/api/configaudit/service/status').length,
        (element('grid-findings').reloads || 0) - before[0], (element('grid-accepted').reloads || 0) - before[1]];
};
check('Accepted: two rows, then the same two, then one after a delete, then a failed call',
    [acceptedLoad([{}, {}]), acceptedLoad([{}, {}]), acceptedLoad([{}]), (() => {
        asked.length = 0;
        acceptedGrid.options.responseHandler({status: 'failed'});
        return [asked.length, 0, 0];
    })()],
    [[0, 0, 0], [0, 0, 0], [1, 1, 0], [0, 0, 0]]);

/* each tab's explanation: a help block hidden until full help is on, and the tab's switch for it */
const markup = volt.split('</script>')[1];
check('the explanations: help blocks, hidden until full help is on',
    (markup.match(/<div [^>]*data-for="help_for_[a-z]+"[^>]*>/g) || []),
    ['<div class="hidden text-muted ca-note" data-for="help_for_findings">',
        '<div class="hidden text-muted ca-note" data-for="help_for_accepted">']);
check('... each tab with its own full help switch', (markup.match(/id="show_all_help_[a-z]+"/g) || []),
    ['id="show_all_help_findings"', 'id="show_all_help_accepted"']);

/* the formatters */
const f = findingsGrid.options.formatters;
const r1 = {check: 'R1', group: 'rules', severity: 'high', ref: '11111111-1111-4111-8111-111111111111', hidden: false,
    link: '/ui/firewall/filter#search=11111111-1111-4111-8111-111111111111', count: null};
check('severity: a red label, its word', f.severity({}, r1), '<span class="label label-danger">High</span>');
check('check: its number and its group', f.check({}, r1), '<code>R1</code> Rules');
check('finding: its title and its advice from the map', f.finding({}, r1).indexOf('A pass rule lets everything in from outside') > 0 &&
    f.finding({}, r1).indexOf('Narrow it to the hosts and ports it is for') > 0, true);
check('finding: an apostrophe in the map shown as one', f.finding({}, {check: 'M5'}).indexOf('root&#039;s') < 0 &&
    f.finding({}, {check: 'M5'}).indexOf("root's") > 0, true);
check('object: the uuid, as code', f.object({}, r1), '<code>11111111-1111-4111-8111-111111111111</code>');
check('object: hidden from a user who may not open its page', f.object({}, {ref: '', hidden: true}),
    '<span class="text-muted">hidden</span>');
check('object: a count, for the old rules', f.object({}, {ref: '', hidden: false, count: 3}), (3).toLocaleString());
check('object: none', f.object({}, {ref: '', hidden: false, count: null}), '-');
check('page: a link to it', f.page({}, r1),
    '<a href="/ui/firewall/filter#search=11111111-1111-4111-8111-111111111111"><i class="fa fa-fw fa-external-link"></i><span> Open</span></a>');
check('page: none', f.page({}, {link: ''}), '-');
/* what the API gives comes escaped (htmlspecialchars, no quotes); markup in it is shown, never run */
const odd = {check: 'U1', group: 'users', severity: 'high', ref: 'a&lt;img src=x onerror=alert(1)&gt;"b', hidden: false,
    link: '/ui/auth/user" onmouseover="alert(1)', count: null};
check('object: markup in a name written as text', f.object({}, odd),
    '<code>a&lt;img src=x onerror=alert(1)&gt;&quot;b</code>');
check('page: a quote in a link kept inside the attribute', f.page({}, odd).indexOf('href="/ui/auth/user&quot; onmouseover=&quot;alert(1)"') > 0,
    true);
check('severity and group not known: written as text', [f.severity({}, {severity: '<b>'}), f.check({}, {check: 'R1', group: 'nope'})],
    ['<span class="label label-default">&lt;b&gt;</span>', '<code>R1</code> ']);

/* Accept */
const accept = findingsGrid.commands.accept;
check('Accept: offered on a finding whose object is shown, not on one hidden',
    [accept.filter({getData: () => r1}), accept.filter({getData: () => ({hidden: true})})], [true, false]);
asked.length = 0;
const user = {check: 'U1', group: 'users', severity: 'high', ref: 'o&amp;neil', hidden: false, link: '/ui/auth/user'};
accept.method({}, {getData: () => user});
check('Accept: asked first, nothing sent', [dialogs.length, asked.length], [1, 0]);
dialogs[0].callback(false);
check('Accept: not confirmed, nothing sent', asked.length, 0);
answers['/api/configaudit/settings/add_accepted'] = {result: 'saved'};
dialogs[0].callback(true);
check('Accept: the check and the object as they are, sent to Settings', asked[0],
    ['POST', '/api/configaudit/settings/add_accepted', {finding: {check: 'U1', ref: "o&neil", description: ''}}]);
check('Accept: the cards and both grids read again', [asked[1][1], element('grid-findings').reloads > 0,
    element('grid-accepted').reloads > 0], ['/api/configaudit/service/status', true, true]);

/* the accepted findings */
check('Accepted: no Copy', acceptedGrid.commands.copy.filter(), false);
check('Accepted: edited and deleted through Settings', [acceptedGrid.get, acceptedGrid.set, acceptedGrid.del],
    ['/api/configaudit/settings/get_accepted/', '/api/configaudit/settings/set_accepted/',
        '/api/configaudit/settings/del_accepted/']);
const a = acceptedGrid.options.formatters;
check('Accepted: still found, or not any more', [a.found({}, {found: true}), a.found({}, {found: false})],
    ['found by the last run', '<span class="text-muted">not found by the last run</span>']);

/* the audit switched off by the self-check: the last findings stay, and the page says above its tabs why there are no newer */
status(Object.assign({}, run, {selfcheck: 'off'}));
check('switched off by the self-check: said above the tabs, the last run\'s score still there', [element('ca-held').shown,
    element('ca-held').text, cards()[0].value], [true, 'Audit: switched off by the self-check: something it relies on in OPNsense ' +
    'changed. It is switched on again when a later check passes: every hour, and at the next boot or update.', '\u206679 / 100\u2069']);
status(run);
check('on again: nothing of it said', element('ca-held').shown, false);
check('the line lies above the tabs', volt.indexOf('id="ca-held"') > 0 && volt.indexOf('id="ca-held"') < volt.indexOf('id="maintabs"'), true);

/* Run */
asked.length = 0;
answers['/api/configaudit/service/run'] = run;
element('runAct').handlers.click.call({tagName: 'BUTTON', node: element('runAct')});
check('Run: one POST, the cards drawn from its answer', [asked.map(x => x[0] + ' ' + x[1]), cards()[0].value],
    [['POST /api/configaudit/service/run'], '\u206679 / 100\u2069']);
check('Run: the button usable again after', element('runAct').props.disabled, false);
answers['/api/configaudit/service/run'] = nothing;
element('runAct').handlers.click.call({tagName: 'BUTTON', node: element('runAct')});
check('Run, and the call failed: its result could not be read, the button usable again',
    [cards().map(c => [c.cls, c.value]), clean(), element('ca-none').shown, element('runAct').props.disabled], UNREAD.concat([false]));

console.log(failed ? failed + ' of ' + checks + ' checks failed' : checks + ' checks passed');
process.exit(failed ? 1 : 0);
