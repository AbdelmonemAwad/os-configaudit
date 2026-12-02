<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-configaudit (https://github.com/AbdelmonemAwad/os-configaudit). Any copy, port,
 * translation or rewrite of this file, by any person or tool, must keep these lines and the
 * BSD-2-Clause licence text; removing them infringes the author's copyright.
 */

namespace OPNsense\ConfigAudit\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\ConfigAudit\Findings;
use OPNsense\Core\ACL;
use OPNsense\Core\Backend;

/**
 * The page's questions and its Run. The audit runs as root through configd: the web GUI reads neither
 * config.xml for it nor the plugin's state in /var/db/os-configaudit.
 */
class ServiceController extends ApiControllerBase
{
    /**
     * audit.py's answer, or null when there is none
     */
    private function ask($action)
    {
        $answer = json_decode((string)(new Backend())->configdRun('configaudit ' . $action), true);
        return is_array($answer) ? $answer : null;
    }

    /**
     * OPNsense's own test of whether the user asking may open a page
     */
    private function mayOpen()
    {
        $acl = new ACL();
        $user = $this->getUserName();
        return function ($url) use ($acl, $user) {
            return $acl->isPageAccessible($user, $url);
        };
    }

    /**
     * the cards: the score, the counts, when it ran, what could not be checked; the interfaces facing
     * outside only where the user may open their pages
     */
    public function statusAction()
    {
        return Findings::summary($this->ask('last'), $this->mayOpen());
    }

    /**
     * the Findings tab: the open findings of the last run, the object of each only where the user may
     * open the page that fixes it
     */
    public function searchFindingsAction()
    {
        return $this->searchRecordsetBase(
            Findings::rows($this->ask('last'), $this->mayOpen()),
            ['check', 'group', 'severity', 'ref'],
            'order'
        );
    }

    /**
     * Run now: the checks run and the result kept; what the cards show of it
     */
    public function runAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        return Findings::summary($this->ask('run'), $this->mayOpen());
    }
}
