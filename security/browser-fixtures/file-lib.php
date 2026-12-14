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
 * Disposable standard file-routing callback.
 *
 * @package local_qualitytest
 * @copyright 2026 Moodle Plugin Quality Framework contributors
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
defined('MOODLE_INTERNAL') || die();

/**
 * Serve only synthetic assignment-context files to authorized actors.
 *
 * @param stdClass $course Course record.
 * @param stdClass $cm Course module.
 * @param context $context File context.
 * @param string $filearea File area.
 * @param array $args File path arguments.
 * @param bool $forcedownload Requested download mode.
 * @param array $options File options.
 * @return bool False on denial; successful delivery terminates.
 */
function local_qualitytest_pluginfile($course, $cm, $context, $filearea, $args, $forcedownload, $options = []) {
    global $CFG, $USER, $DB;
    if ($CFG->wwwroot !== 'http://127.0.0.1:8766' || $context->contextlevel !== CONTEXT_MODULE ||
            !$cm || $cm->modname !== 'assign' || !in_array($filearea, ['routedfeedback', 'releasedfeedback'], true) || count($args) !== 2) {
        return false;
    }
    require_login($course, false, $cm);
    if (isguestuser() || !is_enrolled($context, $USER, '', true) || !has_capability('mod/assign:view', $context)) {
        return false;
    }
    $submission = $DB->get_record('assign_submission', ['id' => (int) $args[0]]);
    $filename = $filearea === 'releasedfeedback' ? 'academic.txt' : 'routed.txt';
    if (!$submission || (int) $submission->assignment !== (int) $cm->instance || $args[1] !== $filename) {
        return false;
    }
    if ((int) $submission->userid !== (int) $USER->id) {
        if (!has_capability('mod/assign:grade', $context)) {
            return false;
        }
        if ((int) groups_get_activity_groupmode($cm) === SEPARATEGROUPS &&
                !has_capability('moodle/site:accessallgroups', $context)) {
            $allowed = groups_get_activity_allowed_groups($cm, $USER->id);
            $target = groups_get_all_groups($course->id, $submission->userid, $cm->groupingid);
            if (!array_intersect_key($allowed, $target)) {
                return false;
            }
        }
    }
    if ($filearea === 'releasedfeedback') {
        require_once($CFG->dirroot . '/mod/assign/locallib.php');
        $assign = new \assign($context, $cm, $course);
        if ((int) $submission->userid !== (int) $USER->id) {
            return false;
        }
        if ($assign->get_grading_status($USER->id) !== ASSIGN_MARKING_WORKFLOW_STATE_RELEASED) {
            return false;
        }
    }
    $file = get_file_storage()->get_file($context->id, 'local_qualitytest', $filearea, $submission->id, '/', $filename);
    if (!$file || $file->is_directory()) {
        return false;
    }
    send_stored_file($file, 0, 0, true);
    return false;
}
