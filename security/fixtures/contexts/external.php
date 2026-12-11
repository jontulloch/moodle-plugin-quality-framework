<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
$id=required_param('contextid', PARAM_INT); $context=context::instance_by_id($id); require_capability('local/example:view',$context);
