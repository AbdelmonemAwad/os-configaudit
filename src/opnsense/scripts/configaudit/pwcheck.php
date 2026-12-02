<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-configaudit (https://github.com/AbdelmonemAwad/os-configaudit). Any copy, port,
 * translation or rewrite of this file, by any person or tool, must keep these lines and the
 * BSD-2-Clause licence text; removing them infringes the author's copyright.
 *
 * Whether each password hash given is the factory password's: one hash a line on standard input,
 * "factory" or "not" a line on standard output, in the same order, and nothing else - no hash is
 * ever written back, and the hashes never come on the command line, where ps would show them.
 *
 * The one password tried is the one OPNsense is installed with. password_verify() is what
 * OPNsense's own login uses, so a hash made again with a new salt, or at another cost, is still
 * recognised - phase 0's lab found the factory password on both appliances, once at cost 11. Python
 * 3.13, OPNsense 26.7's, has no crypt module, so audit.py asks PHP, which every OPNsense has.
 *
 *   echo "$hash" | php pwcheck.php
 */

while (($line = fgets(STDIN)) !== false) {
    $hash = rtrim($line, "\r\n");
    echo ($hash !== '' && password_verify('opnsense', $hash)) ? "factory\n" : "not\n";
}
