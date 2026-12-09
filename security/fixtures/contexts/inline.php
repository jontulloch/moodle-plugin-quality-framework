<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
require_capability('local/example:view',context_module::instance($cmid));
