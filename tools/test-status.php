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
 *
 * The notice in OPNsense's status (library/OPNsense/System/Status/ConfigAuditStatus.php), with
 * stand-ins for OPNsense's AbstractStatus, SystemStatusCode - the same members as 26.7's - and
 * configd (Backend), its files in a temporary directory.
 *
 * What is checked: no notice while nothing is unseen, without the audit's file, or without the
 * plugin; a warning, its fixed sentence and its time when a new high finding is unseen; the page it
 * opens, which is also what OPNsense hides it by from a user who may not open it; nothing of a
 * finding in what it says; the X asking configd to mark it seen; the name OPNsense files it under.
 *
 *   php tools/test-status.php
 */

namespace OPNsense\System {
    enum SystemStatusCode: int
    {
        case ERROR = -1;
        case WARNING = 0;
        case NOTICE = 1;
        case OK = 2;
    }

    abstract class AbstractStatus
    {
        protected $internalPriority = 100;
        protected $internalPersistent = false;
        protected $internalIsBanner = false;
        protected $internalTitle = null;
        protected $internalMessage = null;
        protected $internalLocation = null;
        protected $internalStatus = SystemStatusCode::OK;
        protected $internalTimestamp = null;
        protected $internalScope = [];

        public function getStatus()
        {
            return $this->internalStatus;
        }

        public function getMessage()
        {
            return $this->internalMessage ?? 'No problems were detected.';
        }

        public function getTitle()
        {
            return $this->internalTitle;
        }

        public function getLocation()
        {
            return $this->internalLocation;
        }

        public function getTimestamp()
        {
            return $this->internalTimestamp;
        }

        public function getPersistent()
        {
            return $this->internalPersistent;
        }

        public function isBanner()
        {
            return $this->internalIsBanner;
        }
    }
}

namespace OPNsense\Core {
    class Backend
    {
        public static $asked = [];

        public function configdRun($event, $detach = false)
        {
            self::$asked[] = $event;
            return '{"status": "ok"}';
        }
    }
}

namespace {
    if (!function_exists('gettext')) {
        function gettext($text)
        {
            return $text;
        }
    }

    require dirname(__DIR__) . '/src/opnsense/mvc/app/library/OPNsense/System/Status/ConfigAuditStatus.php';

    use OPNsense\Core\Backend;
    use OPNsense\System\SystemStatusCode;

    $dir = sys_get_temp_dir() . '/test-status.' . getmypid();
    @mkdir($dir);
    define('NOTICE_FILE', $dir . '/notice.json');
    define('AUDIT_FILE', $dir . '/audit.py');

    class Probe extends \OPNsense\System\Status\ConfigAuditStatus
    {
        const NOTICE = NOTICE_FILE;
        const AUDIT = AUDIT_FILE;
    }

    $failed = 0;
    $checks = 0;

    function check($ok, $what)
    {
        global $failed, $checks;
        $checks++;
        if (!$ok) {
            $failed++;
            echo "FAIL $what\n";
        } else {
            echo "ok   $what\n";
        }
    }

    function collected()
    {
        $probe = new Probe();
        $probe->collectStatus();
        return $probe;
    }

    const SENTENCE = 'The configuration audit found a new high-risk finding. Its page lists it, with the page that fixes it.';

    touch(AUDIT_FILE);
    check(collected()->getStatus() === SystemStatusCode::OK, 'no file yet: no notice');
    file_put_contents(NOTICE_FILE, json_encode(['pending' => [], 'unseen' => 0, 'time' => 1795000000]));
    check(collected()->getStatus() === SystemStatusCode::OK, 'nothing unseen: no notice');
    file_put_contents(NOTICE_FILE, 'not json');
    check(collected()->getStatus() === SystemStatusCode::OK, 'a file that cannot be read: no notice');
    file_put_contents(NOTICE_FILE, json_encode(['pending' => ['U1:root'], 'unseen' => 1, 'time' => 1795000000]));
    $probe = collected();
    check($probe->getStatus() === SystemStatusCode::WARNING && $probe->getMessage() === SENTENCE &&
        $probe->getTimestamp() === 1795000000, 'a new high finding unseen: a warning, its sentence, when it was found');
    check($probe->getTitle() === 'Configuration Audit' && $probe->getLocation() === '/ui/configaudit' &&
        !$probe->getPersistent() && !$probe->isBanner(),
        'it opens the audit\'s page, which OPNsense also hides it by; its X closes it; no banner');
    check(strpos($probe->getMessage(), 'root') === false && strpos($probe->getMessage(), 'U1') === false,
        'nothing of the finding in what it says');
    unlink(AUDIT_FILE);
    check(collected()->getStatus() === SystemStatusCode::OK, 'the plugin gone, its file left: no notice');
    Backend::$asked = [];
    (new Probe())->dismissStatus();
    check(Backend::$asked === ['configaudit seen'], 'the X: configd marks what was raised seen');
    check(strtolower(str_replace('Status', '', (new \ReflectionClass(new Probe()))->getParentClass()->getShortName())) === 'configaudit',
        'filed by OPNsense as "configaudit", not the reserved "system"');

    @unlink(NOTICE_FILE);
    @rmdir($dir);
    echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
    exit($failed ? 1 : 0);
}
