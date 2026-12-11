<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
$id=$_POST['id']; require_sesskey(); $DB->update_record('synthetic',$record);
