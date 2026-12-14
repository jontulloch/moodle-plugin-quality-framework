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


// Use core generator only in disposable CLI environment for routed file topology.
require_once($CFG->libdir . '/testing/generator/lib.php');
$generator = new testing_data_generator();
$student = $DB->get_record('user', ['username' => 'qualitystudent'], '*', MUST_EXIST);
$peer = $DB->get_record('user', ['username' => 'qualitypeer'], '*', MUST_EXIST);
$teacher = $generator->create_user(['username' => 'qualitygrader', 'password' => 'Synthetic-Grader-Only-123!']);
update_internal_user_password($teacher, 'Synthetic-Grader-Only-123!');
$course = $generator->create_course(['groupmode' => SEPARATEGROUPS, 'groupmodeforce' => 1]);
$other = $generator->create_course();
foreach ([$student, $peer] as $actor) {
    $generator->enrol_user($actor->id, $course->id, 'student');
}
$generator->enrol_user($teacher->id, $course->id, 'teacher');
$generator->enrol_user($peer->id, $other->id, 'student');
$group = $generator->create_group(['courseid' => $course->id]);
$second = $generator->create_group(['courseid' => $course->id]);
foreach ([$student, $teacher] as $actor) {
    $generator->create_group_member(['groupid' => $group->id, 'userid' => $actor->id]);
}
$generator->create_group_member(['groupid' => $second->id, 'userid' => $peer->id]);
$activity = $generator->create_module('assign', ['course' => $course->id]);
$sibling = $generator->create_module('assign', ['course' => $course->id]);
$foreign = $generator->create_module('assign', ['course' => $other->id]);
$context = \context_module::instance($activity->cmid);
$role = $DB->get_field('role', 'id', ['shortname' => 'teacher'], MUST_EXIST);
assign_capability('moodle/site:accessallgroups', CAP_PROHIBIT, $role, $context->id, true);
$manifest = [];
$targets = ['owner' => [$activity, $student], 'peer' => [$activity, $peer],
    'sibling' => [$sibling, $student], 'foreign' => [$foreign, $peer]];
foreach ($targets as $label => [$assignment, $actor]) {
    $context = \context_module::instance($assignment->cmid);
    $id = $DB->insert_record('assign_submission', (object) [
        'assignment' => $assignment->id, 'userid' => $actor->id, 'timecreated' => time(),
        'timemodified' => time(), 'status' => 'draft', 'groupid' => 0, 'attemptnumber' => 0, 'latest' => 1,
    ]);
    $file = get_file_storage()->create_file_from_string([
        'contextid' => $context->id, 'component' => 'local_qualitytest', 'filearea' => 'routedfeedback',
        'itemid' => $id, 'filepath' => '/', 'filename' => 'routed.txt', 'userid' => $actor->id,
    ], 'SYNTHETIC-ROUTED-' . $label);
    $manifest[$label] = ['context' => $context->id, 'item' => $id, 'hash' => $file->get_contenthash()];
}
file_put_contents($CFG->dataroot . '/quality-file-manifest.json', json_encode($manifest));


// Separate assessment for release and anonymous response tests.
require_once($CFG->dirroot . '/mod/assign/locallib.php');
$academic = $generator->create_module('assign', [
    'course' => $course->id, 'markingworkflow' => 1, 'blindmarking' => 1, 'grade' => 100,
]);
$academiccontext = \context_module::instance($academic->cmid);
$assign = new \assign($academiccontext, null, null);
$academicmanifest = ['cmid' => $academic->cmid, 'context' => $academiccontext->id];
foreach (['owner' => $student, 'peer' => $peer] as $label => $actor) {
    $submission = $assign->get_user_submission($actor->id, true, 0);
    $grade = $assign->get_user_grade($actor->id, true, 0);
    $grade->grade = $label === 'owner' ? 73 : 84;
    $DB->update_record('assign_grades', $grade);
    $flags = $assign->get_user_flags($actor->id, true);
    $flags->workflowstate = ASSIGN_MARKING_WORKFLOW_STATE_READYFORRELEASE;
    $assign->update_user_flags($flags);
    $mapping = (int) $assign->get_uniqueid_for_user($actor->id);
    if ($mapping <= 0 || (int) $assign->get_user_id_for_uniqueid($mapping) !== (int) $actor->id) {
        throw new RuntimeException('Synthetic participant mapping verification failed');
    }
    get_file_storage()->create_file_from_string([
        'contextid' => $academiccontext->id, 'component' => 'local_qualitytest', 'filearea' => 'releasedfeedback',
        'itemid' => $submission->id, 'filepath' => '/', 'filename' => 'academic.txt', 'userid' => $actor->id,
    ], 'SYNTHETIC-ACADEMIC-' . $label);
    $academicmanifest[$label] = ['item' => $submission->id, 'mapping' => $mapping,
        'identity' => $actor->username];
}
// A separate editing teacher is permitted to release; the existing grader cannot.
$releaser = $generator->create_user(['username' => 'qualityreleaser', 'password' => 'Synthetic-Release-Only-123!']);
update_internal_user_password($releaser, 'Synthetic-Release-Only-123!');
$generator->enrol_user($releaser->id, $course->id, 'editingteacher');
foreach (['mod/assign:releasegrades', 'mod/assign:managegrades', 'mod/assign:revealidentities'] as $capability) {
    assign_capability($capability, CAP_PROHIBIT, $role, $academiccontext->id, true);
}
file_put_contents($CFG->dataroot . '/quality-academic-manifest.json', json_encode($academicmanifest));
