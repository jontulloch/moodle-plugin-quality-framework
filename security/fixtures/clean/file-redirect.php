<?php
// Static controls only; never executed.
function synthetic_read_control() {
    $name = required_param('name', PARAM_RAW);
    $path = __DIR__ . '/synthetic.txt';
    return file_get_contents($path);
}
function synthetic_write_control() {
    $value = required_param('value', PARAM_RAW);
    return file_put_contents(__DIR__ . '/synthetic.txt', $value);
}
function synthetic_redirect_control() {
    $value = optional_param('filter', '', PARAM_RAW);
    redirect(new moodle_url('/local/qualitytest/index.php'));
}
