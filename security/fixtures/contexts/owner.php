<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
$id=required_param('userid', PARAM_INT); $context=context_user::instance($id); if ($id === $USER->id) { echo 'Synthetic'; }
