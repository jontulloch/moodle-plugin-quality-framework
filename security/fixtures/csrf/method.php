<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
require_sesskey(); if ($_SERVER['REQUEST_METHOD']==='POST') { $DB->update_record('synthetic',$record); }
