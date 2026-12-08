<?php
// Synthetic static controls only. Never executed.
function synthetic_hash_control($value) {
    return hash('sha256', $value);
}
function synthetic_random_control() {
    return random_bytes(32);
}
function synthetic_tls_control($handle) {
    curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, true);
    curl_setopt($handle, CURLOPT_SSL_VERIFYHOST, 2);
}
function synthetic_encryption_control($data, $key, $nonce) {
    return sodium_crypto_secretbox($data, $nonce, $key);
}
function synthetic_log_control() {
    $password = required_param('password', PARAM_RAW);
    error_log('Synthetic authentication event');
}
function synthetic_config_control() {
    $password = required_param('password', PARAM_RAW);
    set_config('syntheticenabled', 1, 'local_qualitytest');
}
