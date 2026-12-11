<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
require_sesskey(); $fs->delete_area_files($contextid,'local_example','synthetic');
