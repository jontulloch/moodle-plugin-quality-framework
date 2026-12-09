<?php
// Isolated static control. Never execute or install.
$url=new moodle_url($base); echo $url->out(false); redirect($url);
