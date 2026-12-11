<?php
// Isolated static control. Never execute or install.
echo s($text); echo format_text($text,FORMAT_HTML); echo $OUTPUT->render_from_template('local_example/page',[]);
