<?php
// Static only. Never execute or install.
require_once(__DIR__ . '/../../config.php');
if (is_siteadmin()) { echo 'Synthetic'; }
