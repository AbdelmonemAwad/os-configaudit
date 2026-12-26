<?php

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
 */

namespace OPNsense\ConfigAudit;

/**
 * The audit's answer (scripts/configaudit/audit.py, through configd) as the page may show it to the
 * user asking. The findings are a map of the firewall's weak points, so a finding's object - a rule's
 * uuid, an interface, a user's name - and its link are given only to a user who may open the page
 * that fixes it (settled point 7); the finding itself, its check and its severity, are given to every
 * user of the page. The cards get counts and no finding's object; the line under them names an
 * interface facing outside only to a user who may open its page, as R4's object is named.
 *
 * Nothing from the answer is passed on as it came: each field is checked for its form - a finding
 * whose object is not one line without quotes or angle brackets, as the model keeps an accepted
 * one's, is left out - and a link must be a path on this firewall (not //another-host), so nothing in
 * it can reach the page as markup or lead off it.
 */
class Findings
{
    const CHECK = '/^[A-Z][0-9]{1,2}$/';
    const GROUP = '/^[a-z]{1,16}$/';
    const LINK = '/^\/(?!\/)[A-Za-z0-9_.\/?=#-]{1,200}$/';
    /* a finding's object, in the form the model keeps it in for an accepted one (ConfigAudit.xml: ref) */
    const REF = '/^[^\r\n<>"]{0,128}$/u';
    const SEVERITIES = ['high', 'medium', 'low', 'info'];

    /**
     * The findings of an answer, open or accepted, as this user may see them, in the answer's order
     * @param array $answer audit.py's answer
     * @param callable $mayOpen function (string $url): bool - ACL::isPageAccessible for the user
     * @param bool $accepted the accepted findings rather than the open ones
     * @return array rows for the grid
     */
    public static function rows($answer, $mayOpen, $accepted = false)
    {
        $rows = [];
        foreach ((is_array($answer) ? ($answer['findings'] ?? []) : []) as $found) {
            if (!is_array($found) || !empty($found['accepted']) !== $accepted) {
                continue;
            }
            $check = (string)($found['check'] ?? '');
            $severity = (string)($found['severity'] ?? '');
            if (!preg_match(self::CHECK, $check) || !in_array($severity, self::SEVERITIES, true)) {
                continue;
            }
            $ref = (string)($found['ref'] ?? '');
            if (!preg_match(self::REF, $ref)) {
                continue;
            }
            $link = self::link($found['link'] ?? '');
            $visible = $link !== '' && $mayOpen($link);
            $rows[] = [
                'key' => $check . ':' . ($visible ? $ref : '#' . count($rows)),
                'order' => count($rows),
                'check' => $check,
                'group' => preg_match(self::GROUP, (string)($found['group'] ?? '')) ? (string)$found['group'] : '',
                'severity' => $severity,
                'points' => (int)($found['points'] ?? 0),
                'ref' => $visible ? $ref : '',
                'hidden' => !$visible && $ref !== '',
                'link' => $visible ? $link : '',
                'count' => isset($found['count']) ? (int)$found['count'] : null,
                'accepted' => $accepted,
            ];
        }
        return $rows;
    }

    /**
     * Whether this user may see the object of a finding of this check and object: its own link
     * from the answer when the answer holds it, else the check's page
     */
    public static function visible($answer, $check, $ref, $mayOpen)
    {
        $link = '';
        foreach ((is_array($answer) ? ($answer['findings'] ?? []) : []) as $found) {
            if (is_array($found) && (string)($found['check'] ?? '') === $check && (string)($found['ref'] ?? '') === $ref) {
                $link = self::link($found['link'] ?? '');
                break;
            }
        }
        if ($link === '') {
            $link = self::link($answer['links'][$check] ?? '');
        }
        return $link !== '' && $mayOpen($link);
    }

    /**
     * The open finding of this check and object in the answer, or null
     */
    public static function open($answer, $check, $ref)
    {
        foreach ((is_array($answer) ? ($answer['findings'] ?? []) : []) as $found) {
            if (
                is_array($found) && empty($found['accepted']) && (string)($found['check'] ?? '') === $check &&
                (string)($found['ref'] ?? '') === $ref
            ) {
                return $found;
            }
        }
        return null;
    }

    /**
     * What the cards and the quiet lines show: the score, counts, when, the notes - no finding's
     * object. Of the interfaces facing outside, the line under the cards names only those whose own
     * page the user may open, as R4's object is shown, and counts the rest.
     * @param array $answer audit.py's answer
     * @param callable $mayOpen function (string $url): bool - ACL::isPageAccessible for the user
     */
    public static function summary($answer, $mayOpen)
    {
        if (!is_array($answer) || !in_array($answer['status'] ?? '', ['ok', 'none'], true)) {
            return ['status' => 'error'];
        }
        $out = [
            'status' => $answer['status'],
            'nightly' => !empty($answer['nightly']),
            'xgs' => !empty($answer['xgs']),
            'selfcheck' => in_array($answer['selfcheck'] ?? null, ['off', 'late'], true) ? $answer['selfcheck'] : null,
        ];
        if ($answer['status'] === 'none') {
            return $out;
        }
        $counts = [];
        foreach (self::SEVERITIES as $severity) {
            $counts[$severity] = (int)($answer['counts'][$severity] ?? 0);
        }
        $notes = [];
        foreach ((array)($answer['notes'] ?? []) as $note) {
            if (is_array($note) && preg_match('/^[a-z_]{1,32}$/', (string)($note['code'] ?? ''))) {
                $notes[] = ['code' => (string)$note['code'], 'count' => (int)($note['count'] ?? 0)];
            }
        }
        $outside = array_values(array_filter(array_map('strval', (array)($answer['outside'] ?? [])), function ($key) {
            return preg_match('/^[a-z][a-z0-9_]{0,31}$/', $key) === 1;
        }));
        $shown = array_values(array_filter($outside, function ($key) use ($mayOpen) {
            return $mayOpen('/interfaces.php?if=' . $key);
        }));
        return $out + [
            'time' => (int)($answer['time'] ?? 0),
            'seconds' => (float)($answer['seconds'] ?? 0),
            'trigger' => ($answer['trigger'] ?? '') === 'nightly' ? 'nightly' : 'now',
            'score' => max(0, min(100, (int)($answer['score'] ?? 0))),
            'counts' => $counts,
            'accepted' => (int)($answer['accepted'] ?? 0),
            'users' => (int)($answer['users'] ?? 0),
            'outside' => $shown,
            'outside_hidden' => count($outside) - count($shown),
            'notes' => $notes,
        ];
    }

    private static function link($value)
    {
        $value = (string)$value;
        return preg_match(self::LINK, $value) ? $value : '';
    }
}
