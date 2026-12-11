<?php
// Isolated static control; never execute or install.
$submission=$assign->get_user_submission($userid,false); $attempt=$submission->attemptnumber; $record=$DB->get_record('assign_submission',['id'=>$id]);
