<?php
// Static non-web control; never execute.
define('CLI_SCRIPT', true);
require_once(__DIR__ . '/../../../config.php');
$DB->update_record('synthetic',$record);
