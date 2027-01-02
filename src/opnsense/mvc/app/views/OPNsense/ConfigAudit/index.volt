{#
 # SPDX-License-Identifier: BSD-2-Clause
 # Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 # Origin: os-configaudit (https://github.com/AbdelmonemAwad/os-configaudit). These lines bind every
 # copy of this file and every work made from it or from any part of it, whole or in excerpt: a
 # port, a translation into any human or programming language, a rewording, a restructuring or a
 # rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 # produces with this file or any part of it as its input. Each such work keeps these lines and the
 # BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 # rewording these lines, or presenting such a work without them, infringes the author's copyright.
 #
 # System: Configuration Audit (XGS: Configuration Audit when os-xgs-npu is installed) - the
 # firewall's configuration checked, read only: a score, each finding with the page that fixes it,
 # the findings accepted, and the settings.
 #}

<style>
    /* KIT-CSS-BEGIN */
    .xgs-cards { display: flex; flex-wrap: wrap; gap: 12px; padding: 15px; }
    .xgs-cards.xgs-top { padding: 0 0 15px; }
    .xgs-card { flex: 1 1 200px; min-width: 190px; border: 1px solid rgba(128, 128, 128, 0.25);
                border-inline-start: 4px solid #9e9e9e; border-radius: 3px; padding: 10px 14px;
                background-color: rgba(128, 128, 128, 0.04); }
    .xgs-card.ok { border-inline-start-color: #5cb85c; }
    .xgs-card.warn { border-inline-start-color: #f0ad4e; }
    .xgs-card.bad { border-inline-start-color: #d9534f; }
    .xgs-card .k { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; opacity: 0.6; }
    .xgs-card .v { font-size: 19px; font-weight: 600; line-height: 1.3; margin: 2px 0; }
    .xgs-card .s { font-size: 12px; opacity: 0.7; }
    .xgs-card .fa { opacity: 0.35; float: inline-end; font-size: 18px; margin-top: 2px; }
    .xgs-head { padding-top: 5px; padding-bottom: 5px; font-size: 16px; }
    /* KIT-CSS-END */
    /* A theme's line of one pixel beside a grid's rows makes them wider than the grid, and a bar stood under each
       table: without that line a bar is there when a column is out of view, and it leads to it. */
    .tabulator .tabulator-tableholder, .tabulator .tabulator-tableholder .tabulator-table { border-left-width: 0; border-right-width: 0; }
    /* a title of two words takes two lines; a word is never parted */
    .tabulator .tabulator-header .tabulator-col .tabulator-col-content .tabulator-col-title { white-space: normal; word-break: normal; }
    .ca-note { padding: 0 15px 10px; }
    .ca-foot { padding: 0 15px 15px; }
    /* each tab's one line of context; the full help switch at the end of the line */
    .ca-bar { padding: 10px 15px; }
    .ca-bar .pull-right > * { margin-inline-start: 6px; }
    /* a finding's advice, under its title, in the row's own cell */
    .ca-advice { display: block; font-size: 12px; opacity: 0.75; white-space: normal; }
    .ca-title { white-space: normal; }
</style>

<script>
    $(document).ready(function () {
        /* KIT-JS-BEGIN */
        /* A string as OPNsense's API and Volt's lang._() hand it over - escaped - made plain for .text(). */
        function plain(value) {
            return $('<textarea/>').html(value === null || value === undefined ? '' : String(value)).text();
        }

        /* One card: cls '' (grey, no judgement), 'ok', 'warn' or 'bad'; icon a Font Awesome name. */
        function card(cls, icon, key, value, sub) {
            return $('<div class="xgs-card"/>').addClass(cls)
                .append($('<i class="fa"/>').addClass(icon))
                .append($('<div class="k"/>').text(plain(key)))
                .append($('<div class="v"/>').text(plain(value)))
                .append($('<div class="s"/>').text(plain(sub || ' ')));
        }

        /* Until the first reading: the same cards, their keys, and an ellipsis for every value. */
        function cards_wait(target, keys) {
            $(target).empty();
            $.each(keys, function (i, key) {
                $(target).append(card('', 'fa-ellipsis-h', key, '…', ''));
            });
        }

        /* The selected tab kept in the address, as on OPNsense's own tabbed pages. */
        function keep_tab() {
            if (window.location.hash !== '') {
                $('a[href="' + window.location.hash + '"]').tab('show');
            }
            $('.nav-tabs a').on('shown.bs.tab', function (e) {
                history.pushState(null, null, e.target.hash);
            });
        }
        /* KIT-JS-END */

        /* HELP-BEGIN */
        /* "full help" of a tab: OPNsense 26.7.3 and later opens the help of the form around the switch, and around this one
           there is none. So the page opens what stands in no form, and keeps the switches of its tabs alike. */
        function full_help() {
            const outside = function () {
                return $(this).closest('form[id^="frm"]').length === 0;
            };
            const $switches = $('[id*="show_all_help"]').filter(outside);
            $switches.click(function () {
                const on = $(this).hasClass('fa-toggle-on');
                $switches.toggleClass('fa-toggle-on text-success', on).toggleClass('fa-toggle-off text-danger', !on);
                $('[data-for*="help_for"]').filter(outside).toggleClass('show', on).toggleClass('hidden', !on);
            });
        }
        /* HELP-END */

        /* a part the self-check has switched off (selfcheck.py), or whose switch is not done yet: said above the tabs,
           whichever is open */
        function say_held(target, part, how) {
            $(target).text(!how ? '' : plain(part) + ': ' + plain(how === 'late' ?
                "{{ lang._('not yet switched off, or on again, by the self-check: something it relies on in OPNsense changed. It is tried every hour, and at the next boot or update; until then it may be as it was.') }}" :
                "{{ lang._('switched off by the self-check: something it relies on in OPNsense changed. It is switched on again when a later check passes: every hour, and at the next boot or update.') }}")).toggle(!!how);
        }

        /* CA-CHECKS-BEGIN */
        /* Each check's texts and each group's name as the page shows them, the English as
           checks.json writes it - this map is made from checks.json by tools/gen-data-strings.py,
           which checks it is current. */
        const check_text = {
            'R1': {'title': "{{ lang._('A pass rule lets everything in from outside') }}", 'advice': "{{ lang._('The rule passes traffic from any source to any destination, on every port, on an interface that faces outside. Narrow it to the hosts and ports it is for, or remove it.') }}"},
            'R2': {'title': "{{ lang._('A rule lets anyone outside reach the web GUI or SSH') }}", 'advice': "{{ lang._('The rule passes traffic from any address, on an interface that faces outside, to the firewall itself on the port of the web GUI or of SSH: its destination is This Firewall, or holds the firewall\'s own address there - any, or the interface\'s network - where that service listens. Narrow the destination to the hosts the rule is for, and let only the addresses that manage the firewall reach it, or manage it through a VPN.') }}"},
            'R3': {'title': "{{ lang._('Rules of the old kind are still in the configuration') }}", 'advice': "{{ lang._('They are loaded as they are, but the rules page does not show them. The migration page moves them to the new rules.') }}"},
            'R4': {'title': "{{ lang._('An outside interface does not block private or bogon networks') }}", 'advice': "{{ lang._('Block private networks or Block bogon networks is off on this interface, so traffic from addresses that cannot come from the internet reaches the rules. Turn both on, unless private addresses come in on it on purpose: from a provider whose own network is private, or through a VPN tunnel.') }}"},
            'N1': {'title': "{{ lang._('A port forward sends traffic from outside to the web GUI or SSH') }}", 'advice': "{{ lang._('The forward takes traffic arriving on an interface that faces outside to an address of the firewall itself, on the port of the web GUI or of SSH. Remove it, and manage the firewall through a VPN.') }}"},
            'N2': {'title': "{{ lang._('A port forward passes traffic without any rule') }}", 'advice': "{{ lang._('Its filter rule is set to Pass: pf lets the forwarded traffic through without a rule, so no rule narrows it or logs it. Set it to Register rule, and narrow that rule.') }}"},
            'N3': {'title': "{{ lang._('A port forward opens remote administration of an inside host to anyone') }}", 'advice': "{{ lang._('SSH, Telnet, Windows file sharing, Remote Desktop or VNC on a host inside is reachable from any address. Limit the source of the forward to the addresses that need it, or use a VPN.') }}"},
            'N4': {'title': "{{ lang._('A whole host is mapped one-to-one on an outside interface') }}", 'advice': "{{ lang._('Every port of the host inside is reachable through its outside address, as far as the rules on that interface let it. Check that they pass only what the host serves.') }}"},
            'M1': {'title': "{{ lang._('The anti-lockout rule opens the web GUI and SSH on an outside interface') }}", 'advice': "{{ lang._('OPNsense puts the anti-lockout rule on the first interface - LAN, then OPT1 and the next, then WAN - and here that interface faces outside: the web GUI and SSH are open to everyone there, before any rule of yours. Assign an inside interface, or turn the anti-lockout rule off and allow the managing addresses with a rule.') }}"},
            'M2': {'title': "{{ lang._('The web GUI is served over plain HTTP') }}", 'advice': "{{ lang._('Passwords and sessions cross the network unencrypted. Choose HTTPS.') }}"},
            'M3': {'title': "{{ lang._('The web GUI listens on every interface') }}", 'advice': "{{ lang._('It answers on the interfaces that face outside too, as far as the rules let traffic through. Choose the inside interfaces it should listen on.') }}"},
            'M4': {'title': "{{ lang._('A protection of the web GUI is turned off') }}", 'advice': "{{ lang._('The DNS rebind check or the HTTP_REFERER enforcement is off, which lets a page of another site reach the web GUI through the browser of someone logged in to it. Turn both on.') }}"},
            'M5': {'title': "{{ lang._('SSH lets root log in') }}", 'advice': "{{ lang._('Log in over SSH as an administrator of your own, and turn root\'s login off.') }}"},
            'M6': {'title': "{{ lang._('SSH takes passwords') }}", 'advice': "{{ lang._('A password can be guessed and a key cannot. Give each user who needs SSH a key, then turn password login over SSH off.') }}"},
            'M7': {'title': "{{ lang._('SSH listens on every interface') }}", 'advice': "{{ lang._('It answers on the interfaces that face outside too, as far as the rules let traffic through. Choose the inside interfaces it should listen on.') }}"},
            'M8': {'title': "{{ lang._('The console menu has no password') }}", 'advice': "{{ lang._('Anyone at the console or its serial port gets the menu, and a shell and a factory reset with it. Turn on the password protection of the console menu.') }}"},
            'U1': {'title': "{{ lang._('A user still has the factory password') }}", 'advice': "{{ lang._('It is the password OPNsense is installed with, known to everyone. Change it now.') }}"},
            'U2': {'title': "{{ lang._('A password is kept in an old kind of hash') }}", 'advice': "{{ lang._('It is none of the kinds OPNsense makes: Argon2id, bcrypt or SHA-512 crypt. Set the password again.') }}"},
            'U3': {'title': "{{ lang._('No password policy is in force') }}", 'advice': "{{ lang._('Any password is taken, however short. Turn on the policy of the Local Database server and give it a minimum length.') }}"},
            'U4': {'title': "{{ lang._('An administrator logs in without a second factor') }}", 'advice': "{{ lang._('A password alone guards full access. Give the user a TOTP seed, and choose TOTP servers alone under Authentication, Server in System: Settings: Administration: OPNsense takes the first server that accepts a login, so the Local Database left beside a TOTP server still lets a password alone in.') }}"},
            'U5': {'title': "{{ lang._('A user of SSH has no key while SSH takes passwords') }}", 'advice': "{{ lang._('The user logs in over SSH with a password alone. Give the user a key, then turn password login over SSH off.') }}"},
            'U6': {'title': "{{ lang._('A user has a weak SSH key') }}", 'advice': "{{ lang._('A DSA key, or an RSA key of fewer than 2048 bits, can be broken. Replace it with an Ed25519 key, or an RSA key of 3072 bits or more.') }}"},
            'U7': {'title': "{{ lang._('A password has not been changed for a long time') }}", 'advice': "{{ lang._('It is older than the age Settings gives. Set a new one.') }}"},
            'U8': {'title': "{{ lang._('API keys belong to root or to a user who is disabled or expired') }}", 'advice': "{{ lang._('A key of root\'s has every right, and a key of an account no longer in use is easily forgotten. Remove these keys, and give the program that needs one a user of its own, with only the rights it needs.') }}"},
            'X1': {'title': "{{ lang._('The Intrusion Detection sees only how connections start') }}", 'advice': "{{ lang._('In IDS mode, or in IPS mode without Inspect, then hardware, Suricata sees how each connection starts and nothing after the coprocessor takes it over. Inspect, then hardware in XGS: Settings, with the Intrusion Detection in IPS mode, has each connection inspected before it goes into hardware.') }}"},
            'X2': {'title': "{{ lang._('Traffic carried in hardware is not counted in pf') }}", 'advice': "{{ lang._('A connection the coprocessor forwards stops adding to its pf states and to the rule that passed it. Turn on Count hardware traffic in pf in XGS: Settings.') }}"}
        };
        const group_text = {
            'rules': "{{ lang._('Rules') }}",
            'nat': "{{ lang._('NAT') }}",
            'admin': "{{ lang._('Administration') }}",
            'users': "{{ lang._('Users and passwords') }}",
            'xgs': "{{ lang._('XGS') }}"
        };
        /* CA-CHECKS-END */

        const severity_text = {
            'high': "{{ lang._('High') }}",
            'medium': "{{ lang._('Medium') }}",
            'low': "{{ lang._('Low') }}",
            'info': "{{ lang._('Info') }}"
        };
        const severity_label = {'high': 'label-danger', 'medium': 'label-warning', 'low': 'label-info', 'info': 'label-default'};
        /* what a run could not check, as audit.py names it */
        const note_text = {
            'php': "{{ lang._('The factory password was not checked: PHP did not answer.') }}",
            'verify_limit': "{{ lang._('The factory password was checked for the first %s users only.') }}",
            'xgs_status': "{{ lang._('The check of the Intrusion Detection was not done: os-xgs-npu\'s status did not answer.') }}"
        };

        function count(n) {
            return n === null || n === undefined || n === '' ? '-' : Number(n).toLocaleString();
        }

        function when(ts) {
            return ts ? new Date(ts * 1000).toLocaleString() : '-';
        }

        /*
         * Four cards (the page kit's row): the score, the high findings, the medium and the low, and the
         * last run. A finding accepted counts in none of them but the score's sub-line.
         */
        function draw(data) {
            const $cards = $('#ca-cards').empty();
            say_held('#ca-held', "{{ lang._('Audit') }}", data && data.selfcheck);
            $('#ca-notes').empty();
            $('#ca-clean').hide();
            /* the audit answers ok, or none before its first run; a call that failed - the session ended,
               no connection - leaves something else here, and no score */
            if (!data || (data.status !== 'ok' && data.status !== 'none')) {
                $cards.append(card('bad', 'fa-check-square-o', "{{ lang._('Configuration Audit') }}",
                    "{{ lang._('Its result could not be read.') }}", ''));
                $('#ca-none').hide();
                return;
            }
            const nightly = data.nightly ? "{{ lang._('nightly at 03:30') }}" : "{{ lang._('nightly run off') }}";
            $('#ca-xgs').toggle(!!data.xgs);
            $('#ca-alone').toggle(!data.xgs);
            if (data.status === 'none') {
                $cards.append(card('', 'fa-check-square-o', "{{ lang._('Score') }}", '-', "{{ lang._('not run yet') }}"));
                $cards.append(card('', 'fa-exclamation-circle', "{{ lang._('High') }}", '-', ''));
                $cards.append(card('', 'fa-exclamation-triangle', "{{ lang._('Medium') }}", '-', ''));
                $cards.append(card('', 'fa-clock-o', "{{ lang._('Last run') }}", '-', nightly));
                $('#ca-none').show();
                $('#ca-outside').text('');
                return;
            }
            $('#ca-none').hide();
            const c = data.counts || {};
            const open = (c.high || 0) + (c.medium || 0) + (c.low || 0) + (c.info || 0);
            let state = 'ok';
            if (c.high) {
                state = 'bad';
            } else if (data.score < 100) {
                state = 'warn';
            }
            /* U+2066, U+2069: a page from right to left would write "79 / 100" as "100 / 79" */
            $cards.append(card(state, 'fa-check-square-o', "{{ lang._('Score') }}", '\u2066' + data.score + ' / 100\u2069',
                count(open) + ' ' + "{{ lang._('open') }}" + ' · ' + count(data.accepted) + ' ' + "{{ lang._('accepted') }}"));
            $cards.append(card(c.high ? 'bad' : 'ok', 'fa-exclamation-circle', "{{ lang._('High') }}", count(c.high),
                "{{ lang._('15 points each') }}"));
            $cards.append(card(c.medium ? 'warn' : '', 'fa-exclamation-triangle', "{{ lang._('Medium') }}", count(c.medium),
                "{{ lang._('Low') }}" + ' ' + count(c.low) + ' · ' + "{{ lang._('Info') }}" + ' ' + count(c.info)));
            $cards.append(card('', 'fa-clock-o', "{{ lang._('Last run') }}", when(data.time),
                Number(data.seconds || 0).toLocaleString() + ' s · ' + nightly));
            /* the interfaces facing outside: by name where the user may open their pages, the rest counted */
            const outside = (data.outside || []).slice();
            if (data.outside_hidden) {
                outside.push(plain("{{ lang._('%s hidden') }}").replace('%s', count(data.outside_hidden)));
            }
            /* the names kept apart from the sentence behind them (U+2068, U+2069): on a page written from right to left
               "wan. os-xgs-npu" stood as one Latin line, with the two in each other's place */
            $('#ca-outside').text(plain("{{ lang._('Interfaces facing outside:') }}") + ' ' +
                (outside.length ? '\u2068' + outside.join(', ') + '\u2069' : plain("{{ lang._('none') }}")) + '.');
            $.each(data.notes || [], function (i, note) {
                if (note_text[note.code]) {
                    $('#ca-notes').append($('<div class="text-warning"/>').text(plain(note_text[note.code]).replace('%s', count(note.count))));
                }
            });
            /* Findings empty after a run: why - the grid lists the open findings the status counts */
            empty_line('#ca-clean', !open, "{{ lang._('No finding is open: every check passed, or what it found is accepted.') }}");
        }

        /* the line beside a grid that says why it is empty, shown only while it is */
        function empty_line(target, empty, text) {
            $(target).text(plain(text)).toggle(!!empty);
        }

        /* the same line for a grid the page edits: decided from the grid's own answer each time it loads -
           after a delete too - and not shown when a search phrase found nothing, or when the answer is not
           a list of rows (a call that failed) */
        function empty_by_grid(target, text) {
            let phrase = '';
            return {
                requestHandler: function (request) {
                    phrase = request && request.searchPhrase ? String(request.searchPhrase) : '';
                    return request;
                },
                responseHandler: function (response) {
                    const rows = response && Array.isArray(response.rows) ? response.rows : null;
                    empty_line(target, !phrase && rows !== null && !rows.length, text);
                    return response;
                }
            };
        }

        function refresh() {
            ajaxGet('/api/configaudit/service/status', {}, function (data) {
                draw(data);
            });
        }

        function reload() {
            refresh();
            $('#grid-findings').bootgrid('reload');
            $('#grid-accepted').bootgrid('reload');
        }

        /* a finding's object: hidden from a user who may not open the page that fixes it */
        function object(row) {
            if (row.hidden) {
                return '<span class="text-muted">' + $('<span/>').text(plain("{{ lang._('hidden') }}")).html() + '</span>';
            }
            if (row.count !== null && row.count !== undefined) {
                return count(row.count);
            }
            return row.ref ? $('<code/>').text(plain(row.ref)).prop('outerHTML') : '-';
        }

        function finding(check) {
            const text = check_text[check] || {'title': check, 'advice': ''};
            return $('<div/>').append($('<span class="ca-title"/>').text(plain(text.title)))
                .append($('<span class="ca-advice"/>').text(plain(text.advice))).html();
        }

        /* The grids' rows are built by the API controllers, each field checked for its form there;
           what is text goes through .text() here all the same. */
        $('#grid-findings').UIBootgrid({
            search: '/api/configaudit/service/search_findings',
            commands: {
                accept: {
                    method: function (event, cell) {
                        const row = cell.getData();
                        BootstrapDialog.confirm({
                            title: "{{ lang._('Accept this finding') }}",
                            message: "{{ lang._('An accepted finding leaves the score and the cards, and is listed under Accepted, where a description can say why. Deleting it there counts it again.') }}",
                            type: BootstrapDialog.TYPE_WARNING,
                            btnOKLabel: "{{ lang._('Accept') }}",
                            callback: function (yes) {
                                if (!yes) {
                                    return;
                                }
                                ajaxCall('/api/configaudit/settings/add_accepted',
                                    {'finding': {'check': row.check, 'ref': plain(row.ref), 'description': ''}}, function () {
                                        reload();
                                    });
                            }
                        });
                    },
                    classname: 'fa fa-fw fa-check',
                    title: "{{ lang._('Accept') }}",
                    sequence: 10,
                    filter: function (cell) {
                        return !cell.getData().hidden;
                    }
                }
            },
            options: {
                selection: false,
                responsive: true,
                formatters: {
                    severity: function (column, row) {
                        return '<span class="label ' + (severity_label[row.severity] || 'label-default') + '">' +
                            $('<span/>').text(plain(severity_text[row.severity] || row.severity)).html() + '</span>';
                    },
                    check: function (column, row) {
                        return '<code>' + row.check + '</code> ' + $('<span/>').text(plain(group_text[row.group] || '')).html();
                    },
                    finding: function (column, row) {
                        return finding(row.check);
                    },
                    object: function (column, row) {
                        return object(row);
                    },
                    page: function (column, row) {
                        if (!row.link) {
                            return '-';
                        }
                        return $('<a/>').attr('href', plain(row.link)).append($('<i class="fa fa-fw fa-external-link"/>'))
                            .append($('<span/>').text(' ' + plain("{{ lang._('Open') }}"))).prop('outerHTML');
                    }
                }
            }
        });

        /* Accepted's grid: its empty line, and a delete there puts a finding back among the open ones, so
           fewer rows than its last load reads the status and Findings again - the cards, the score and
           the Findings empty line follow it without a Refresh. Its own grid is not reloaded here. */
        const accepted_options = empty_by_grid('#ca-accepted-empty', "{{ lang._('No finding is accepted: Accept on a finding in Findings puts it here.') }}");
        const accepted_empty = accepted_options.responseHandler;
        let accepted_rows = null;
        accepted_options.responseHandler = function (response) {
            const rows = response && Array.isArray(response.rows) ? response.rows : null;
            const total = rows === null ? null : Number(response.total !== undefined ? response.total : rows.length);
            if (total !== null && accepted_rows !== null && total < accepted_rows) {
                refresh();
                $('#grid-findings').bootgrid('reload');
            }
            if (total !== null) {
                accepted_rows = total;
            }
            return accepted_empty(response);
        };

        $('#grid-accepted').UIBootgrid({
            search: '/api/configaudit/settings/search_accepted',
            get: '/api/configaudit/settings/get_accepted/',
            set: '/api/configaudit/settings/set_accepted/',
            del: '/api/configaudit/settings/del_accepted/',
            commands: {
                copy: {
                    filter: function () {
                        return false;
                    }
                }
            },
            options: Object.assign(accepted_options, {
                selection: false,
                responsive: true,
                formatters: {
                    check: function (column, row) {
                        return '<code>' + row.check + '</code>';
                    },
                    finding: function (column, row) {
                        return finding(row.check);
                    },
                    object: function (column, row) {
                        return object(row);
                    },
                    found: function (column, row) {
                        return row.found ? $('<span/>').text(plain("{{ lang._('found by the last run') }}")).html() :
                            '<span class="text-muted">' + $('<span/>').text(plain("{{ lang._('not found by the last run') }}")).html() + '</span>';
                    }
                }
            })
        });

        /* Run now: the checks run, the result kept */
        $('#runAct').click(function () {
            const $button = $(this).prop('disabled', true);
            $('#ca-run-progress').addClass('fa fa-spinner fa-pulse');
            ajaxCall('/api/configaudit/service/run', {}, function (data) {
                $('#ca-run-progress').removeClass('fa fa-spinner fa-pulse');
                $button.prop('disabled', false);
                draw(data);
                $('#grid-findings').bootgrid('reload');
                $('#grid-accepted').bootgrid('reload');
            });
        });

        $('#refreshAct').click(function () {
            reload();
        });

        /* Settings' Apply: saved, then a run on them, so what is shown follows what was set */
        mapDataToFormUI({'frm_general': '/api/configaudit/settings/get'}).done(function () {
            $('.selectpicker').selectpicker('refresh');
        });
        $('#applyAct').click(function () {
            const $button = $(this).prop('disabled', true);
            $('#frm_general_progress').addClass('fa fa-spinner fa-pulse');
            const done = function () {
                $('#frm_general_progress').removeClass('fa fa-spinner fa-pulse');
                $button.prop('disabled', false);
            };
            saveFormToEndpoint('/api/configaudit/settings/set', 'frm_general', function () {
                ajaxCall('/api/configaudit/service/run', {}, function (data) {
                    done();
                    draw(data);
                    $('#grid-findings').bootgrid('reload');
                });
            }, false, done);
        });

        cards_wait('#ca-cards', ["{{ lang._('Score') }}", "{{ lang._('High') }}", "{{ lang._('Medium') }}",
            "{{ lang._('Last run') }}"]);
        refresh();
        full_help();
        keep_tab();
    });
</script>

<div class="xgs-cards xgs-top" id="ca-cards"></div>
<div class="text-muted clearfix" style="padding: 0 0 10px;">
    <button id="refreshAct" class="btn btn-default btn-xs pull-right" type="button" title="{{ lang._('Refresh') }}"><i class="fa fa-fw fa-refresh"></i></button>
    <span>{{ lang._('Read only: the audit reads the configuration and changes nothing in it.') }}</span>
    <span id="ca-outside"></span>
    <span id="ca-xgs" style="display: none;">{{ lang._('os-xgs-npu is installed: two of its settings are checked too.') }}</span>
    <span id="ca-alone" style="display: none;">{{ lang._('Without os-xgs-npu its two checks are left out.') }}</span>
    <div id="ca-notes"></div>
</div>

<div id="ca-held" class="alert alert-warning" role="alert" style="display: none; margin: 0 0 10px;"></div>
<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#findings">{{ lang._('Findings') }}</a></li>
    <li><a data-toggle="tab" href="#accepted">{{ lang._('Accepted') }}</a></li>
    <li><a data-toggle="tab" href="#settings">{{ lang._('Settings') }}</a></li>
</ul>

<div class="tab-content content-box">
    <div id="findings" class="tab-pane active">
        <div class="ca-bar clearfix">
            <span class="pull-right">
                <span><i class="fa fa-info-circle fa-sm fa-fw text-primary"></i> <small>{{ lang._('full help') }}</small> <a href="#"><i class="fa fa-toggle-off fa-fw text-danger" id="show_all_help_findings"></i></a></span>
            </span>
            <span class="text-muted">{{ lang._('What the last run of the audit found, each with the page of OPNsense that fixes it.') }}</span>
        </div>
        <div class="hidden text-muted ca-note" data-for="help_for_findings">
            {{ lang._('Each finding names its check, the object it is about and the page of OPNsense that fixes it. The score is 100 less 15 points for each high finding, 5 for each medium and 1 for each low; information costs nothing, and an accepted finding is left out. The object is shown only where you may open that page. Passwords are judged by their hashes alone: whether one is still the factory password, the kind of hash, and when it was set; no other password is tried.') }}
        </div>
        <table id="grid-findings" class="table table-condensed table-hover table-striped table-responsive">
            <thead>
                <tr>
                    <th data-column-id="key" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="severity" data-formatter="severity" data-type="string" data-width="7em">{{ lang._('Severity') }}</th>
                    <th data-column-id="check" data-formatter="check" data-type="string" data-width="12em">{{ lang._('Check') }}</th>
                    <th data-column-id="finding" data-formatter="finding" data-sortable="false">{{ lang._('Finding') }}</th>
                    <th data-column-id="ref" data-formatter="object" data-type="string" data-width="16em">{{ lang._('Object') }}</th>
                    <th data-column-id="link" data-formatter="page" data-sortable="false" data-width="7em">{{ lang._('Fix') }}</th>
                    <th data-column-id="commands" data-formatter="commands" data-sortable="false" data-width="7em">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot></tfoot>
        </table>
        <div id="ca-none" class="text-muted ca-note" style="display: none;">
            {{ lang._('The audit has not run yet: Run now, or wait for the nightly run.') }}
        </div>
        <div id="ca-clean" class="text-muted ca-note" style="display: none;"></div>
        <div class="ca-foot">
            <button id="runAct" class="btn btn-primary" type="button"><b>{{ lang._('Run now') }}</b> <i id="ca-run-progress"></i></button>
        </div>
    </div>
    <div id="accepted" class="tab-pane">
        <div class="ca-bar clearfix">
            <span class="pull-right">
                <span><i class="fa fa-info-circle fa-sm fa-fw text-primary"></i> <small>{{ lang._('full help') }}</small> <a href="#"><i class="fa fa-toggle-off fa-fw text-danger" id="show_all_help_accepted"></i></a></span>
            </span>
            <span class="text-muted">{{ lang._('The findings accepted as choices made on purpose, left out of the score.') }}</span>
        </div>
        <div class="hidden text-muted ca-note" data-for="help_for_accepted">
            {{ lang._('A finding accepted with Accept, for a choice made on purpose: it stays out of the score and the cards while its row is here. Deleting the row counts it again.') }}
        </div>
        <table id="grid-accepted" class="table table-condensed table-hover table-striped" data-editDialog="DialogAccepted">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="check" data-formatter="check" data-type="string" data-width="6em">{{ lang._('Check') }}</th>
                    <th data-column-id="finding" data-formatter="finding" data-sortable="false">{{ lang._('Finding') }}</th>
                    <th data-column-id="ref" data-formatter="object" data-type="string" data-width="16em">{{ lang._('Object') }}</th>
                    <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                    <th data-column-id="found" data-formatter="found" data-type="boolean" data-width="12em">{{ lang._('Last run') }}</th>
                    <th data-column-id="commands" data-formatter="commands" data-sortable="false" data-width="7em">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot></tfoot>
        </table>
        <div id="ca-accepted-empty" class="text-muted ca-note" style="display: none;"></div>
    </div>
    <div id="settings" class="tab-pane">
        {{ partial("layout_partials/base_form", ['fields': generalForm, 'id': 'frm_general', 'apply_btn_id': 'applyAct']) }}
    </div>
</div>

{{ partial("layout_partials/base_dialog", ['fields': formDialogAccepted, 'id': 'DialogAccepted', 'label': lang._('Accepted finding')]) }}
{{ partial("OPNsense/ConfigAudit/credit") }}
