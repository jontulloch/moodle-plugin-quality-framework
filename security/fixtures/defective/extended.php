<?php
// Deliberate static defects. Never execute, install or package.
function probe_eval_variant($value) {
    $other = $value;
    eval($other);
}
function probe_shell_variant($value) {
    $other = $value;
    shell_exec($other);
}
function probe_decode_variant($value) {
    unserialize($value, ['allowed_classes' => true]);
}
function probe_query_variant($DB) {
    $input = $_POST['name'];
    $value = trim($input);
    return $DB->get_record_sql('SELECT * FROM {synthetic} WHERE name = ' . $value);
}
function probe_echo_variant() {
    $input = $_COOKIE['name'];
    $value = trim($input);
    echo $value;
}
function probe_read_variant() {
    $input = $_GET['file'];
    return readfile($input);
}
function probe_write_variant() {
    $input = $_REQUEST['file'];
    unlink($input);
}
function probe_redirect_variant() {
    $input = optional_param('destination', '', PARAM_RAW_TRIMMED);
    redirect($input);
}
function probe_hash_variant($value) {
    return sha1($value);
}
function probe_random_variant() {
    return rand(0, 100);
}
function probe_tls_variant($handle) {
    curl_setopt($handle, CURLOPT_SSL_VERIFYHOST, 0);
}
function probe_encryption_variant($data, $key) {
    return openssl_encrypt($data, 'aes-256-ecb', $key);
}
function probe_log_variant() {
    $token = optional_param('token', '', PARAM_RAW);
    debugging('Synthetic: ' . $token);
}
function probe_config_variant() {
    $password = optional_param('password', '', PARAM_RAW);
    set_config('syntheticpassword', $password, 'local_qualitytest');
}
