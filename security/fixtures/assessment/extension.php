<?php
// Isolated static control; never execute or install.
$flags=$assign->get_user_flags($userid,false); $date=$flags->extensionduedate; $assign->save_user_extension($userid,$date);
