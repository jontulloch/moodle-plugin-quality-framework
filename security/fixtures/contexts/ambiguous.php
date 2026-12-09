<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
$context=context_course::instance($courseid); $context=context_module::instance($cmid); require_capability('local/example:view',$context);
