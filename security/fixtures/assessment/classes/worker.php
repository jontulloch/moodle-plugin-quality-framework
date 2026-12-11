<?php
// Isolated static control; never execute or install.
class worker { function run() { $DB->delete_records('assignfeedback_file',['id'=>$id]); } }
