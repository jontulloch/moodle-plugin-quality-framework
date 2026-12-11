<?php
// Static synthetic control; never execute or install.
require_once(__DIR__ . '/../../config.php');
$record=$DB->get_record('synthetic',['id'=>1]); echo 'Synthetic';
