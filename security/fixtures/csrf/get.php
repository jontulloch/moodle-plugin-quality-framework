<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
$id=$_GET['id']; require_sesskey(); $DB->delete_records('synthetic',['id'=>$id]);
