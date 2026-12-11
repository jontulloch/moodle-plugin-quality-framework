<?php
// Isolated static control. Never execute or install.
$DB->get_records_sql('SELECT * FROM {synthetic} WHERE id = :id',['id'=>$id]);
