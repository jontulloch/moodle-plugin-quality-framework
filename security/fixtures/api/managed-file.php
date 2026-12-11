<?php
// Isolated static control. Never execute or install.
$fs=get_file_storage(); $file=$fs->get_file($contextid,$component,$area,$itemid,$filepath,$filename); send_stored_file($file);
