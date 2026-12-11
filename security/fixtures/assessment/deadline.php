<?php
// Isolated static control; never execute or install.
$due=$assignment->duedate; $cutoff=$assignment->cutoffdate; $DB->set_field('assign_user_flags','extensionduedate',$date,['id'=>$id]);
