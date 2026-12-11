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
 * Synthetic browser account creation, CLI only.
 *
 * @package local_qualitytest
 * @copyright 2026 Moodle Plugin Quality Framework contributors
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
define('CLI_SCRIPT', true);
require __DIR__ . '/../../config.php';
if ($CFG->wwwroot !== 'http://127.0.0.1:8766') {
    throw new RuntimeException('Disposable site required');
}
require_once($CFG->dirroot . '/user/lib.php');
$user = (object)[
    'username' => 'qualitypeer',
    'password' => 'Synthetic-Peer-Only-123!',
    'firstname' => 'Synthetic',
    'lastname' => 'Peer',
    'email' => 'peer@example.invalid',
    'city' => 'London',
    'country' => 'GB',
    'auth' => 'manual',
    'confirmed' => 1,
    'mnethostid' => $CFG->mnet_localhost_id,
    'suspended' => 0,
    'deleted' => 0,
];
$id = user_create_user($user, false);
$user = $DB->get_record('user', ['id' => $id], '*', MUST_EXIST);
update_internal_user_password($user, 'Synthetic-Peer-Only-123!');


// Actual Moodle-managed files, isolated by user context and synthetic item ID.
require_once($CFG->libdir . '/filelib.php');
foreach (['qualitystudent', 'qualitypeer'] as $username) {
    $owner = $DB->get_record('user', ['username' => $username, 'mnethostid' => $CFG->mnet_localhost_id], '*', MUST_EXIST);
    $context = \context_user::instance($owner->id);
    get_file_storage()->create_file_from_string([
        'contextid' => $context->id,
        'component' => 'local_qualitytest',
        'filearea' => 'confidential',
        'itemid' => 1,
        'filepath' => '/',
        'filename' => 'feedback.txt',
        'userid' => $owner->id,
    ], 'SYNTHETIC-CONFIDENTIAL-' . $username);
}
