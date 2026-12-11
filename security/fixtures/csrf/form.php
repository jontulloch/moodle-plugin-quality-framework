<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
if ($data=$mform->get_data()) { $DB->update_record('synthetic',$record); }
