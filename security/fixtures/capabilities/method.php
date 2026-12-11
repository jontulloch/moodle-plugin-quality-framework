<?php
// Static only. Never execute or install.
require_once(__DIR__ . '/../../config.php');
$helper->require_capability('local/example:manage', $context); echo 'Synthetic';
