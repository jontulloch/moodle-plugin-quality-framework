<?php
// Deliberately flawed static examples. Never executed or installed.
function synthetic_read_probe() {
    $path = required_param('file', PARAM_RAW);
    return file_get_contents($path);
}
function synthetic_write_probe() {
    $path = required_param('file', PARAM_RAW);
    return file_put_contents($path, 'Synthetic content');
}
function synthetic_redirect_probe() {
    $destination = required_param('destination', PARAM_RAW);
    redirect($destination);
}
