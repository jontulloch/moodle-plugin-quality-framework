<?php
// Isolated static control; never execute or install.
$feedback=$DB->get_record('assignfeedback_comments',['id'=>$id]); $file=$fs->get_file($contextid,$component,$area,$itemid,$path,$filename); send_stored_file($file);
