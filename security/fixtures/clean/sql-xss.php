<?php
// Static controls only. Never executed.
function synthetic_safe_query($DB) {
    $value = required_param('name', PARAM_RAW);
    return $DB->get_records_sql('SELECT * FROM {synthetic} WHERE name = ?', [$value]);
}
function synthetic_safe_output() {
    $value = optional_param('name', '', PARAM_RAW);
    echo s($value);
}
