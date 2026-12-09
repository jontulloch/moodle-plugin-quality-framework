<?php
// Static only. Never execute or install.
require_once(__DIR__ . '/../../config.php');
require_capability($capability, $context); echo 'Synthetic';
