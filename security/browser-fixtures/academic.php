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
 * Disposable academic workflow HTTP fixture; not a production endpoint.
 *
 * @package local_qualitytest
 * @copyright 2026 Moodle Plugin Quality Framework contributors
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
require_once(__DIR__ . '/../../config.php');
require_once($CFG->dirroot . '/mod/assign/locallib.php');
if ($CFG->wwwroot !== 'http://127.0.0.1:8766') {
    http_response_code(404);
    exit;
}
$manifest = json_decode(file_get_contents($CFG->dataroot . '/quality-academic-manifest.json'), true);
$cm = get_coursemodule_from_id('assign', $manifest['cmid'], 0, false, MUST_EXIST);
$course = get_course($cm->course);
$context = \context_module::instance($cm->id);
require_login($course, false, $cm);
header('Cache-Control: no-store');
header('Content-Type: application/json');
if (isguestuser() || !is_enrolled($context, $USER, '', true) || !has_capability('mod/assign:view', $context)) {
    http_response_code(403);
    exit;
}
$mapping = (int) required_param('participant', PARAM_INT);
$assign = new \assign($context, $cm, $course);
$userid = $assign->get_user_id_for_uniqueid($mapping);
$allowedmappings = [(int) $manifest['owner']['mapping'], (int) $manifest['peer']['mapping']];
if (!$userid || $mapping <= 0 || !in_array($mapping, $allowedmappings, true)) {
    http_response_code(404);
    exit;
}
$own = (int) $userid === (int) $USER->id;
$grader = has_capability('mod/assign:grade', $context);
if (!$own && !$grader) {
    http_response_code(404);
    exit;
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_sesskey();
    $state = required_param('state', PARAM_ALPHA);
    if (!$grader || !has_any_capability(['mod/assign:releasegrades', 'mod/assign:managegrades'], $context)) {
        http_response_code(403);
        exit;
    }
    if (!in_array($state, ['released', 'inreview'], true)) {
        http_response_code(400);
        exit;
    }
    // This test-only transition exercises an example policy over real flags, not the core release controller.
    $flags = $assign->get_user_flags($userid, false);
    $flags->workflowstate = $state;
    $assign->update_user_flags($flags);
} else if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    exit;
}
$state = $assign->get_grading_status($userid);
if (!$grader && $state !== ASSIGN_MARKING_WORKFLOW_STATE_RELEASED) {
    echo json_encode(['available' => false]);
    exit;
}
$grade = $assign->get_user_grade($userid, false, 0);
$result = ['available' => true, 'participant' => $mapping, 'grade' => (float) $grade->grade];
if ($grader && !$assign->is_blind_marking()) {
    $result['identity'] = $DB->get_field('user', 'username', ['id' => $userid], MUST_EXIST);
}
echo json_encode($result);
