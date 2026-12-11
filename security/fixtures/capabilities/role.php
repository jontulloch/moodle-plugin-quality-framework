<?php
// Static only. Never execute or install.
require_once(__DIR__ . '/../../config.php');
if (user_has_role_assignment($userid, 3)) { echo 'Synthetic'; }
