<?php
// Static control. Never execute or install.
require_once(__DIR__ . '/../../config.php');
$record = $DB->get_record('synthetic', ['id'=>1]); require_login();
