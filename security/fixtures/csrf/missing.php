<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
$DB->delete_records('synthetic',['id'=>1]);
