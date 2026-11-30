<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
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
