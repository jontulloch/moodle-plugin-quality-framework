<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
$id=required_param('courseid', PARAM_INT); $context=context_course::instance($id); require_capability('local/example:view',$context);
