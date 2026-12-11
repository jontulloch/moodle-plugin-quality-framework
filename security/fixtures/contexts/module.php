<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
$id=required_param('cmid', PARAM_INT); $context=context_module::instance($id); require_capability('local/example:view',$context);
