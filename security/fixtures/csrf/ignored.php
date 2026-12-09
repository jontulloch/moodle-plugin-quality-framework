<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
confirm_sesskey(); $DB->insert_record('synthetic',$record);
