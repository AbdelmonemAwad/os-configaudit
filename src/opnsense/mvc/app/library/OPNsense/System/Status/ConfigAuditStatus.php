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

namespace OPNsense\System\Status;

use OPNsense\Core\Backend;
use OPNsense\System\AbstractStatus;
use OPNsense\System\SystemStatusCode;

/**
 * The configuration audit in OPNsense's own notices (settled point 10): a high finding that a run
 * found new - one the run before it did not find - is a notice in the header, opening the audit's
 * page, until it is seen (the X), fixed or accepted.
 *
 * It says that there is one, and nothing of what: no check, no object. OPNsense shows a notice only to
 * a user who may open its page (SystemController::statusAction, by the location below), and
 * translates its message as a whole, so the message is one fixed sentence. It reads one small file
 * audit.py writes (notice.json), so it costs a file read on each status poll and runs nothing;
 * OPNsense collects it through configd, as root, which may read /var/db/os-configaudit.
 */
class ConfigAuditStatus extends AbstractStatus
{
    const NOTICE = '/var/db/os-configaudit/notice.json';
    const AUDIT = '/usr/local/opnsense/scripts/configaudit/audit.py';

    public function __construct()
    {
        $this->internalPriority = 60;
        $this->internalTitle = gettext('Configuration Audit');
        $this->internalLocation = '/ui/configaudit';
    }

    public function collectStatus()
    {
        if (!is_file(static::AUDIT)) {
            return;
        }
        $notice = is_readable(static::NOTICE) ? json_decode((string)@file_get_contents(static::NOTICE), true) : null;
        if (!is_array($notice) || (int)($notice['unseen'] ?? 0) < 1) {
            return;
        }
        $this->internalStatus = SystemStatusCode::WARNING;
        $this->internalTimestamp = (int)($notice['time'] ?? 0) ?: null;
        $this->internalMessage = gettext('The configuration audit found a new high-risk finding. Its page lists it, with the page that fixes it.');
    }

    public function dismissStatus()
    {
        /* the X: what was raised is seen; the next new high finding raises it again */
        (new Backend())->configdRun('configaudit seen');
    }
}
