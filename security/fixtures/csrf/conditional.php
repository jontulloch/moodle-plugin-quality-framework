<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
if ($condition) { require_sesskey(); } $DB->set_field('synthetic','value',1);
