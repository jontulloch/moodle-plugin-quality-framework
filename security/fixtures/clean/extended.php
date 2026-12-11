<?php
// Static controls only. Never execute.
function safe_query_variant($DB) {
    $input = $_POST['name'];
    $value = trim($input);
    return $DB->get_record_sql('SELECT * FROM {synthetic} WHERE name = ?', [$value]);
}
function safe_echo_variant() {
    $input = $_COOKIE['name'];
    $value = trim($input);
    echo htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}
function safe_file_variant() {
    $input = $_GET['content'];
    return file_put_contents(__DIR__ . '/synthetic.txt', $input);
}
function safe_read_variant() {
    return readfile(__DIR__ . '/synthetic.txt');
}
function safe_redirect_variant() {
    redirect(new moodle_url('/local/qualitytest/index.php'));
}
function safe_crypto_variant($handle, $data, $key, $nonce) {
    hash('sha512', $data);
    random_int(0, 100);
    curl_setopt($handle, CURLOPT_SSL_VERIFYHOST, 2);
    return sodium_crypto_secretbox($data, $nonce, $key);
}
function safe_credential_variant() {
    $token = optional_param('token', '', PARAM_RAW);
    debugging('Synthetic event');
    set_config('syntheticflag', true, 'local_qualitytest');
}
function safe_decode_variant($data) {
    return json_decode($data, true, 512, JSON_THROW_ON_ERROR);
}
