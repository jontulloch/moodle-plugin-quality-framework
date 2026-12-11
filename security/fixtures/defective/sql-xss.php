<?php
// Static scanner probes only. Never executed or installed.
function synthetic_query_probe($DB) {
    $value = required_param('name', PARAM_RAW);
    $query = 'SELECT * FROM {synthetic} WHERE name = ' . $value;
    return $DB->get_records_sql($query);
}
function synthetic_output_probe() {
    $value = optional_param('name', '', PARAM_RAW);
    echo $value;
}
