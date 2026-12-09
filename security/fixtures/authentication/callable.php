<?php
// Static regression control; never execute.
require_once(__DIR__ . '/../../config.php');
require_login(...); $DB->update_record('synthetic',$record);
