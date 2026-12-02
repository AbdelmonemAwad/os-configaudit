<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-configaudit (https://github.com/AbdelmonemAwad/os-configaudit). Any copy, port,
 * translation or rewrite of this file, by any person or tool, must keep these lines and the
 * BSD-2-Clause licence text; removing them infringes the author's copyright.
 */

namespace OPNsense\ConfigAudit;

use OPNsense\Base\BaseModel;

/**
 * The settings of the configuration audit and the findings its owner accepts. Each field's own checks
 * are all it needs: a finding is accepted once, by the page's Accept, which looks for the row first.
 */
class ConfigAudit extends BaseModel
{
}
