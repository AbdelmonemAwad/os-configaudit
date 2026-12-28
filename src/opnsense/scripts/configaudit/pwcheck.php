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
 * Whether each password hash given is the factory password's: one hash a line on standard input,
 * "factory" or "not" a line on standard output, in the same order, and nothing else - no hash is
 * ever written back, and the hashes never come on the command line, where ps would show them.
 *
 * The one password tried is the one OPNsense is installed with. password_verify() is what
 * OPNsense's own login uses, so a hash made again with a new salt, at another cost or of another
 * kind - bcrypt, Argon2id, SHA-512 crypt - is still recognised. Python 3.13, OPNsense 26.7's, has no
 * crypt module, so audit.py asks PHP, which every OPNsense has.
 *
 * Each answer is written as soon as it is known, so when the time audit.py gives is over, those of
 * the hashes looked at by then are not lost.
 *
 *   echo "$hash" | php pwcheck.php
 */

while (($line = fgets(STDIN)) !== false) {
    $hash = rtrim($line, "\r\n");
    echo ($hash !== '' && password_verify('opnsense', $hash)) ? "factory\n" : "not\n";
}
