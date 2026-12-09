<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
$key=sesskey(); set_config('synthetic','value','local_example');
