<?php
// Static only. Never execute or install.
require_once(__DIR__ . '/../../config.php');
if (has_capability('local/example:manage', $context)) { $DB->update_record('synthetic', $record); }
