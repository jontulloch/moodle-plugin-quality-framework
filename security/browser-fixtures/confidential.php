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
 * Disposable confidential download fixture, never distributed with a plugin.
 *
 * @package local_qualitytest
 * @copyright 2026 Moodle Plugin Quality Framework contributors
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
require_once(__DIR__ . '/../../config.php');
require_once($CFG->libdir . '/filelib.php');
if ($CFG->wwwroot !== 'http://127.0.0.1:8766') {
    http_response_code(404);
    exit;
}
require_login(null, false);
if (isguestuser()) {
    http_response_code(403);
    exit;
}
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    header('Allow: GET');
    http_response_code(405);
    exit;
}
$owner = required_param('owner', PARAM_ALPHANUMEXT);
$activity = required_param('activity', PARAM_INT);
$filename = required_param('filename', PARAM_FILE);
if (!in_array($owner, ['qualitystudent', 'qualitypeer'], true) || $activity !== 1 || $filename !== 'feedback.txt') {
    http_response_code(404);
    exit;
}
$user = $DB->get_record('user', ['username' => $owner, 'mnethostid' => $CFG->mnet_localhost_id], '*', MUST_EXIST);
$context = \context_user::instance($user->id);
if ((int) $USER->id !== (int) $user->id) {
    http_response_code(404);
    exit;
}
$file = get_file_storage()->get_file($context->id, 'local_qualitytest', 'confidential', $activity, '/', $filename);
if (!$file || $file->is_directory()) {
    http_response_code(404);
    exit;
}
// Zero lifetime, no filters, forced download: never serve an untrusted path.
send_stored_file($file, 0, 0, true);
