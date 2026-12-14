<?php
// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

/**
 * Disposable HTTP session fixture, not distributed with any plugin.
 *
 * @package local_qualitytest
 * @copyright 2026 Moodle Plugin Quality Framework contributors
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
require_once(__DIR__ . '/../../config.php');
if ($CFG->wwwroot !== 'http://127.0.0.1:8766') {
    http_response_code(404);
    exit;
}
// Observe server-side identity before any login guard can redirect or change state.
if ($_SERVER['REQUEST_METHOD'] === 'GET' && optional_param('state', false, PARAM_BOOL)) {
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    echo json_encode([
        'state' => !isloggedin() ? 'anonymous' : (isguestuser() ? 'guest' : 'authenticated'),
    ]);
    exit;
}
require_login(null, false);
if (isguestuser()) {
    http_response_code(403);
    exit;
}
header('Content-Type: application/json');
header('Cache-Control: no-store');
if (!in_array($_SERVER['REQUEST_METHOD'], ['GET', 'POST'], true)) {
    header('Allow: GET, POST');
    http_response_code(405);
    exit;
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_sesskey();
    $value = required_param('value', PARAM_ALPHANUMEXT);
    set_user_preference('qualitytest_session_probe', $value);
}
echo json_encode([
    'actor' => $USER->username,
    'value' => get_user_preferences('qualitytest_session_probe', 'initial'),
]);
