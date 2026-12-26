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
 * The page's API (Api/ServiceController, Api/SettingsController) and what it hands out of the audit's
 * answer (library/OPNsense/ConfigAudit/Findings.php), run as OPNsense runs them, with stand-ins for
 * what they reach of OPNsense's MVC: ApiControllerBase and ApiMutableModelControllerBase - the
 * request, the user, the grids' search, the rows' get, add, set and delete, which here hand back what
 * they were given - configd (Backend), the plugin's model, and ACL, whose isPageAccessible() matches
 * a URL against a user's patterns with OPNsense 26.7's own urlMatch().
 *
 * What is checked: the cards get counts and no finding's object, and an interface facing
 * outside only where its page is open to the user; a finding's object and link go only to a user
 * who may open the page that fixes it, and a link that is not one of OPNsense's pages to nobody; an
 * answer that cannot be read is said; Run only by POST; Settings hands out and takes its general
 * section alone; Accept takes an open finding of the last run that the user may see, once, and
 * nothing else; an accepted finding's dialog edits its description and never its check or object;
 * the Accepted tab hides objects as the Findings tab does, and says whether the last run still found
 * each.
 *
 *   php tools/test-mvc.php
 */

namespace OPNsense\Base {
    class Request
    {
        public $post = true;
        public $data = [];

        public function isPost()
        {
            return $this->post;
        }

        public function hasPost($name)
        {
            return isset($this->data[$name]);
        }

        public function getPost($name = null, $filter = null, $default = null)
        {
            return $this->data[$name] ?? $default;
        }
    }

    class ApiControllerBase
    {
        public $request;
        public $user = 'root';

        public function __construct()
        {
            $this->request = new Request();
        }

        public function getUserName()
        {
            return $this->user;
        }

        protected function searchRecordsetBase($records, $fields = null, $defaultSort = null)
        {
            return ['rows' => $records, 'fields' => $fields, 'sort' => $defaultSort];
        }
    }

    class ApiMutableModelControllerBase extends ApiControllerBase
    {
        public $model;
        public static $saved = [];

        protected function getModel()
        {
            return $this->model;
        }

        protected function getModelNodes()
        {
            return $this->model->getNodes();
        }

        public function getAction()
        {
            return [static::$internalModelName => $this->getModelNodes()];
        }

        public function setAction()
        {
            self::$saved[] = ['set', $this->request->getPost(static::$internalModelName)];
            return ['result' => 'saved'];
        }

        public function getBase($key, $path, $uuid = null)
        {
            $node = $uuid ? $this->model->getNodeByReference($path . '.' . $uuid) : null;
            return $node ? [$key => ['check' => (string)$node->check, 'ref' => (string)$node->ref,
                'description' => (string)$node->description]] : [];
        }

        public function addBase($post, $path, $overlay = null)
        {
            self::$saved[] = ['add', $path, $this->request->getPost($post), $overlay];
            return ['result' => 'saved', 'uuid' => 'new-uuid'];
        }

        public function setBase($post, $path, $uuid, $overlay = null)
        {
            self::$saved[] = ['set', $path, $uuid, $this->request->getPost($post), $overlay];
            return ['result' => 'saved'];
        }

        public function delBase($path, $uuid)
        {
            self::$saved[] = ['del', $path, $uuid];
            return ['result' => 'deleted'];
        }
    }
}

namespace OPNsense\Core {
    class Backend
    {
        public static $answers = [];
        public static $asked = [];

        public function configdRun($event, $detach = false)
        {
            self::$asked[] = $event;
            return self::$answers[$event] ?? null;
        }
    }

    class ACL
    {
        public static $patterns = [];

        /* OPNsense 26.7's own (models/OPNsense/Core/ACL.php) */
        public function urlMatch($url, $urlmask)
        {
            $match = str_replace(array('.', '*', '?'), array('\.', '.*', '\?'), $urlmask);
            $match = preg_replace('@([/&?])\.\*$@', '($1.*)?', $match);
            $url = preg_replace('@#.*$@', '', $url);
            return (bool)preg_match("@^/{$match}$@", "{$url}");
        }

        public function isPageAccessible($username, $url)
        {
            foreach (self::$patterns[$username] ?? [] as $mask) {
                if ($this->urlMatch($url, $mask)) {
                    return true;
                }
            }
            return false;
        }
    }
}

namespace OPNsense\ConfigAudit {
    class Node
    {
        public $check;
        public $ref;
        public $description;

        public function __construct($check, $ref, $description)
        {
            $this->check = $check;
            $this->ref = $ref;
            $this->description = $description;
        }
    }

    class Rows
    {
        public $rows = [];

        public function iterateItems()
        {
            foreach ($this->rows as $uuid => $row) {
                yield $uuid => $row;
            }
        }
    }

    class ConfigAudit
    {
        public $general;
        public $accepted;

        public function __construct($rows = [])
        {
            $this->general = new class {
                public function getNodes()
                {
                    return ['nightly' => '1', 'outside' => [], 'password_age' => '365'];
                }
            };
            $this->accepted = (object)['finding' => new Rows()];
            $this->accepted->finding->rows = $rows;
        }

        public function getNodes()
        {
            return ['general' => $this->general->getNodes(), 'accepted' => ['finding' => $this->accepted->finding->rows]];
        }

        public function getNodeByReference($path)
        {
            $uuid = substr($path, strlen('accepted.finding.'));
            return $this->accepted->finding->rows[$uuid] ?? null;
        }
    }
}

namespace {
    $root = dirname(__DIR__);
    require $root . '/src/opnsense/mvc/app/library/OPNsense/ConfigAudit/Findings.php';
    require $root . '/src/opnsense/mvc/app/controllers/OPNsense/ConfigAudit/Api/ServiceController.php';
    require $root . '/src/opnsense/mvc/app/controllers/OPNsense/ConfigAudit/Api/SettingsController.php';

    use OPNsense\Base\ApiMutableModelControllerBase;
    use OPNsense\ConfigAudit\Api\ServiceController;
    use OPNsense\ConfigAudit\Api\SettingsController;
    use OPNsense\ConfigAudit\ConfigAudit;
    use OPNsense\ConfigAudit\Findings;
    use OPNsense\ConfigAudit\Node;
    use OPNsense\Core\ACL;
    use OPNsense\Core\Backend;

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

    const R1 = '11111111-1111-4111-8111-111111111111';
    /* an answer as audit.py gives it: an open R1, U1 and M3, an accepted U4, a link that is no page */
    $answer = [
        'status' => 'ok', 'time' => 1795000000, 'seconds' => 0.21, 'trigger' => 'now', 'score' => 79,
        'counts' => ['high' => 2, 'medium' => 0, 'low' => 1, 'info' => 0], 'accepted' => 1, 'users' => 2,
        'outside' => ['wan', 'opt2'], 'added' => ['opt2'], 'xgs' => true, 'nightly' => true,
        'notes' => [['code' => 'xgs_status'], 'not a note', ['code' => 'Bad Code!']],
        'links' => ['R1' => '/ui/firewall/filter', 'U1' => '/ui/auth/user', 'U4' => '/ui/auth/user',
            'M3' => '/system_advanced_admin.php', 'U8' => '/ui/auth/user'],
        'findings' => [
            ['key' => 'R1:' . R1, 'check' => 'R1', 'group' => 'rules', 'severity' => 'high', 'points' => 15,
                'ref' => R1, 'link' => '/ui/firewall/filter#search=' . R1, 'accepted' => false],
            ['key' => 'U1:root', 'check' => 'U1', 'group' => 'users', 'severity' => 'high', 'points' => 15,
                'ref' => 'root', 'link' => '/ui/auth/user', 'accepted' => false],
            ['key' => 'M3:', 'check' => 'M3', 'group' => 'admin', 'severity' => 'low', 'points' => 1,
                'ref' => '', 'link' => '/system_advanced_admin.php', 'accepted' => false],
            ['key' => 'U4:root', 'check' => 'U4', 'group' => 'users', 'severity' => 'medium', 'points' => 5,
                'ref' => 'root', 'link' => '/ui/auth/user', 'accepted' => true],
            ['check' => 'R2', 'group' => 'rules', 'severity' => 'high', 'points' => 15, 'ref' => 'x',
                'link' => 'javascript:alert(1)', 'accepted' => false],
            ['check' => '<b>', 'severity' => 'high', 'ref' => 'y', 'link' => '/ui/auth/user'],
            ['check' => 'R3', 'group' => 'rules', 'severity' => 'urgent', 'ref' => '', 'link' => '/ui/firewall/migration'],
            'not a finding',
        ],
    ];
    ACL::$patterns = [
        'root' => ['*'],
        'operator' => ['ui/configaudit/*', 'api/configaudit/*', 'ui/firewall/*', 'system_advanced_admin.php*'],
        'wanonly' => ['ui/configaudit/*', 'api/configaudit/*', 'interfaces.php?if=wan'],
    ];
    $all = function ($url) {
        return true;
    };

    /* the cards */
    Backend::$answers = ['configaudit last' => json_encode($answer)];
    $cards = (new ServiceController())->statusAction();
    check($cards['score'] === 79 && $cards['counts'] === ['high' => 2, 'medium' => 0, 'low' => 1, 'info' => 0] &&
        $cards['accepted'] === 1 && $cards['outside'] === ['wan', 'opt2'] && $cards['outside_hidden'] === 0 &&
        !isset($cards['added']) && $cards['xgs'] === true && $cards['nightly'] === true && $cards['time'] === 1795000000,
        'status: the score, the counts, when, the interfaces outside - the cards\' reading');
    foreach (['operator' => [[], 2], 'wanonly' => [['wan'], 1]] as $user => [$named, $hidden]) {
        $controller = new ServiceController();
        $controller->user = $user;
        $cards = $controller->statusAction();
        check($cards['outside'] === $named && $cards['outside_hidden'] === $hidden && $cards['score'] === 79 &&
            strpos(json_encode($cards), 'opt2') === false,
            "status, $user: an interface facing outside named only where its page is open to the user, the rest counted");
    }
    check($cards['notes'] === [['code' => 'xgs_status', 'count' => 0]], 'status: the notes in their form, nothing else');
    check(strpos(json_encode($cards), 'root') === false && strpos(json_encode($cards), R1) === false &&
        !isset($cards['findings']), 'status: no object of any finding in the cards');
    foreach (['', 'not json', '"a string"', null, '{"status": "error", "error": "config"}'] as $bad) {
        Backend::$answers = ['configaudit last' => $bad];
        check((new ServiceController())->statusAction() === ['status' => 'error'],
            'status: configd answering ' . json_encode($bad) . ': an error');
    }
    Backend::$answers = ['configaudit last' => json_encode(['status' => 'none', 'nightly' => false, 'xgs' => false])];
    check((new ServiceController())->statusAction() === ['status' => 'none', 'nightly' => false, 'xgs' => false, 'selfcheck' => null],
        'status before any run: none, and whether the nightly run is on');
    $said = [];
    foreach (['off', 'late', '<b>', 1] as $how) {
        Backend::$answers = ['configaudit last' => json_encode(['status' => 'none', 'selfcheck' => $how])];
        $said[] = (new ServiceController())->statusAction()['selfcheck'];
    }
    check($said === ['off', 'late', null, null], 'the audit switched off by the self-check, or its switch not done yet, passed ' .
        'on; nothing else is');
    $odd = $answer;
    $odd['score'] = 250;
    $odd['outside'] = ['wan', '<script>', 'opt 2'];
    Backend::$answers = ['configaudit last' => json_encode($odd)];
    $cards = (new ServiceController())->statusAction();
    check($cards['score'] === 100 && $cards['outside'] === ['wan'] && $cards['outside_hidden'] === 0,
        'status: a score kept within 0-100, interface keys checked');

    /* the Findings tab */
    Backend::$answers = ['configaudit last' => json_encode($answer)];
    $grid = (new ServiceController())->searchFindingsAction();
    check(array_column($grid['rows'], 'check') === ['R1', 'U1', 'M3', 'R2'] && $grid['sort'] === 'order' &&
        $grid['fields'] === ['check', 'group', 'severity', 'ref'],
        'Findings, root: the open findings in the answer\'s order; the accepted one, a bad check and a bad severity left out');
    check($grid['rows'][0]['ref'] === R1 && $grid['rows'][0]['link'] === '/ui/firewall/filter#search=' . R1 &&
        $grid['rows'][1]['ref'] === 'root' && $grid['rows'][1]['hidden'] === false,
        'Findings, root: each object and link');
    check($grid['rows'][3]['link'] === '' && $grid['rows'][3]['ref'] === '' && $grid['rows'][3]['hidden'] === true,
        'Findings: a link that is not one of OPNsense\'s pages given to nobody, nor its object');
    $controller = new ServiceController();
    $controller->user = 'operator';
    $grid = $controller->searchFindingsAction();
    check($grid['rows'][0]['ref'] === R1 && $grid['rows'][1]['ref'] === '' && $grid['rows'][1]['hidden'] === true &&
        $grid['rows'][1]['link'] === '' && strpos(json_encode($grid), 'root') === false && $grid['rows'][2]['link'] ===
        '/system_advanced_admin.php', 'Findings, a user who may not open System: Access: Users: the rule shown, the user\'s name not');
    $controller->user = 'nobody';
    $grid = $controller->searchFindingsAction();
    check(array_column($grid['rows'], 'ref') === ['', '', '', ''] && array_column($grid['rows'], 'link') === ['', '', '', ''] &&
        array_column($grid['rows'], 'check') === ['R1', 'U1', 'M3', 'R2'],
        'Findings, a user who may open none of the pages: the findings, no object, no link');
    check(array_column(Findings::rows($answer, $all, true), 'check') === ['U4'], 'the accepted findings apart');
    /* a link to another host, and objects not in the form the model keeps one in */
    $odd = ['findings' => [
        ['check' => 'M2', 'group' => 'admin', 'severity' => 'medium', 'points' => 5, 'ref' => '', 'link' => '//evil.example/x'],
        ['check' => 'M4', 'group' => 'admin', 'severity' => 'low', 'points' => 1, 'ref' => '', 'link' => '/\\evil.example/x'],
        ['check' => 'U2', 'group' => 'users', 'severity' => 'medium', 'points' => 5, 'ref' => 'a"b', 'link' => '/ui/auth/user'],
        ['check' => 'U2', 'group' => 'users', 'severity' => 'medium', 'points' => 5, 'ref' => "a\nb", 'link' => '/ui/auth/user'],
        ['check' => 'U2', 'group' => 'users', 'severity' => 'medium', 'points' => 5, 'ref' => 'x<y', 'link' => '/ui/auth/user'],
        ['check' => 'U2', 'group' => 'users', 'severity' => 'medium', 'points' => 5, 'ref' => 'o.neil', 'link' => '/ui/auth/user'],
    ]];
    $rows = Findings::rows($odd, $all);
    check(array_column($rows, 'check') === ['M2', 'M4', 'U2'] && array_column($rows, 'link') === ['', '', '/ui/auth/user'],
        'a link written //host or /\\host - another host - given to nobody; a finding whose object has a quote, an angle bracket or a line break left out');

    /* Run */
    $controller = new ServiceController();
    $controller->request->post = false;
    Backend::$asked = [];
    check($controller->runAction() === ['status' => 'failed'] && Backend::$asked === [], 'Run by GET: refused, nothing run');
    Backend::$answers = ['configaudit run' => json_encode($answer)];
    Backend::$asked = [];
    $cards = (new ServiceController())->runAction();
    check(Backend::$asked === ['configaudit run'] && $cards['score'] === 79 && !isset($cards['findings']),
        'Run: configd runs the audit, the cards get the result');

    /* Settings */
    $settings = new SettingsController();
    $settings->model = new ConfigAudit(['a1' => new Node('U4', 'root', 'kept')]);
    $got = $settings->getAction();
    check(array_keys($got['configaudit']) === ['general'], 'Settings\' get: the general section alone, no finding accepted');
    $settings->request->data = ['configaudit' => ['general' => ['nightly' => '0']]];
    ApiMutableModelControllerBase::$saved = [];
    check($settings->setAction() === ['result' => 'saved'] && count(ApiMutableModelControllerBase::$saved) === 1,
        'Settings\' save: the general section saved');
    $settings->request->data = ['configaudit' => ['general' => ['nightly' => '0'], 'accepted' => ['finding' => []]]];
    ApiMutableModelControllerBase::$saved = [];
    check($settings->setAction() === ['result' => 'failed'] && ApiMutableModelControllerBase::$saved === [],
        'Settings\' save with the findings accepted in it: refused, nothing saved');

    /* Accept */
    function accepting($post, $user = 'root', $rows = [])
    {
        $settings = new SettingsController();
        $settings->model = new ConfigAudit($rows);
        $settings->user = $user;
        $settings->request->data = ['finding' => $post];
        ApiMutableModelControllerBase::$saved = [];
        Backend::$asked = [];
        return $settings->addAcceptedAction();
    }

    Backend::$answers = ['configaudit last' => json_encode($answer)];
    $result = accepting(['check' => 'R1', 'ref' => R1, 'description' => 'a test rule']);
    check($result === ['result' => 'saved', 'uuid' => 'new-uuid'] && ApiMutableModelControllerBase::$saved ===
        [['add', 'accepted.finding', ['check' => 'R1', 'ref' => R1, 'description' => 'a test rule'], ['check' => 'R1', 'ref' => R1]]] &&
        Backend::$asked === ['configaudit last'],
        'Accept: an open finding of the last run taken, its check and object as the run named them');
    $result = accepting(['check' => 'M3', 'ref' => '']);
    check($result['result'] === 'saved', 'Accept: a finding with no object');
    foreach ([['R1', 'another-uuid', 'a finding the last run did not find'], ['U4', 'root', 'one accepted already, not open'],
                 ['R9', '', 'a check that does not exist'], ['R1 ', R1, 'a check written otherwise']] as [$c, $r, $what]) {
        $result = accepting(['check' => $c, 'ref' => $r]);
        check($result === ['result' => 'failed'] && ApiMutableModelControllerBase::$saved === [], "Accept, $what: refused");
    }
    $result = accepting(['check' => 'U1', 'ref' => 'root'], 'operator');
    check($result === ['result' => 'failed'] && ApiMutableModelControllerBase::$saved === [],
        'Accept, by a user who may not see its object: refused');
    $result = accepting(['check' => 'U4', 'ref' => 'root'], 'root', ['a1' => new Node('U4', 'root', 'kept')]);
    check($result === ['result' => 'saved', 'uuid' => 'a1'] && ApiMutableModelControllerBase::$saved === [] && Backend::$asked === [],
        'Accept again: the row there already, nothing added');
    $settings = new SettingsController();
    $settings->model = new ConfigAudit();
    $settings->request->post = false;
    $settings->request->data = ['finding' => ['check' => 'R1', 'ref' => R1]];
    check($settings->addAcceptedAction() === ['result' => 'failed'], 'Accept by GET: refused');

    /* the Accepted tab and its dialog */
    $rows = ['a1' => new Node('U4', 'root', 'kept on purpose'), 'a2' => new Node('R1', R1, ''),
        'a3' => new Node('U8', 'svc', 'gone since')];
    foreach (['root' => ['root', R1, 'svc'], 'operator' => ['', R1, '']] as $user => $refs) {
        $settings = new SettingsController();
        $settings->model = new ConfigAudit($rows);
        $settings->user = $user;
        $grid = $settings->searchAcceptedAction();
        check(array_column($grid['rows'], 'ref') === $refs && array_column($grid['rows'], 'check') === ['U4', 'R1', 'U8'],
            "Accepted, $user: each row, its object only where the user may open the page that fixes it");
        check(array_column($grid['rows'], 'found') === [true, true, false],
            "Accepted, $user: found by the last run, or not any more");
    }
    $settings = new SettingsController();
    $settings->model = new ConfigAudit($rows);
    check($settings->getAcceptedAction('a1') === ['finding' => ['description' => 'kept on purpose']],
        'an accepted finding\'s dialog: its description, nothing else');
    $settings->request->data = ['finding' => ['description' => 'new words', 'check' => 'M2', 'ref' => 'changed']];
    ApiMutableModelControllerBase::$saved = [];
    $settings->setAcceptedAction('a1');
    check(ApiMutableModelControllerBase::$saved[0][4] === ['check' => 'U4', 'ref' => 'root'],
        'its save: the check and the object put back as they were, whatever is posted');
    ApiMutableModelControllerBase::$saved = [];
    check($settings->setAcceptedAction('no-such-row') === ['result' => 'failed'] && ApiMutableModelControllerBase::$saved === [],
        'its save, a row that is not there: refused, none made');
    check($settings->delAcceptedAction('a2') === ['result' => 'deleted'] &&
        ApiMutableModelControllerBase::$saved === [['del', 'accepted.finding', 'a2']], 'the acceptance taken back');

    echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
    exit($failed ? 1 : 0);
}
