<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
require_sesskey(); if (data_submitted()) { $DB->insert_record('synthetic',$record); }
