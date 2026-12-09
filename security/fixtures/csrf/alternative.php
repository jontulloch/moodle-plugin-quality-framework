<?php
// Static regression control; never execute.
require_once(__DIR__ . '/../../config.php');
if ($condition): $x=1; require_sesskey(); endif; $DB->update_record('synthetic',$record);
