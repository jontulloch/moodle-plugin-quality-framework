<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
if (confirm_sesskey()) { $DB->update_record('synthetic',$record); }
