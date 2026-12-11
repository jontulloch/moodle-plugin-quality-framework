<?php
// Deliberately flawed static controls. Never executed, installed or packaged.
function synthetic_hash_probe($value) {
    return md5($value);
}
function synthetic_random_probe() {
    return mt_rand();
}
function synthetic_tls_probe($handle) {
    curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, false);
}
function synthetic_encryption_probe($data, $key) {
    return openssl_encrypt($data, 'aes-128-ecb', $key);
}
function synthetic_log_probe() {
    $password = required_param('password', PARAM_RAW);
    error_log($password);
}
function synthetic_config_probe() {
    $password = required_param('password', PARAM_RAW);
    set_config('syntheticpassword', $password, 'local_qualitytest');
}
