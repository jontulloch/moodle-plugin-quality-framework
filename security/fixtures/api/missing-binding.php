<?php
// Isolated static control. Never execute or install.
$DB->get_field_sql('SELECT id FROM {synthetic} WHERE id = ?');
