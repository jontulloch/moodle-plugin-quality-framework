<?php
// Static control. Never execute or install.
require_once(__DIR__ . '/../../config.php');
if ($condition) { require_login(); } echo 'Synthetic';
