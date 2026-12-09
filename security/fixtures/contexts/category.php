<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
$context=\context_coursecat::instance($categoryid); require_capability('local/example:view',$context);
