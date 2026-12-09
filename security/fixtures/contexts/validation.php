<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
$context=context_module::instance($cmid); self::validate_context($context);
