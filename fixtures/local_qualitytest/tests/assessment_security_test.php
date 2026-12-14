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
 * Academic assessment security regression tests.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace local_qualitytest;

use PHPUnit\Framework\Attributes\CoversNothing;

/**
 * Test actual Assignment APIs with disposable academic records.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversNothing]
final class assessment_security_test extends \advanced_testcase {
    /**
     * Create independent activities and synthetic assessment participants.
     *
     * @param array $settings Assignment settings.
     * @return array Fixture records.
     */
    private function fixture(array $settings = []): array {
        global $CFG;
        require_once($CFG->dirroot . '/mod/assign/locallib.php');
        $this->resetAfterTest();
        $this->setAdminUser();
        $g = $this->getDataGenerator();
        $course = $g->create_course();
        $other = $g->create_course();
        $student = $g->create_user();
        $peer = $g->create_user();
        $outsider = $g->create_user();
        $teacher = $g->create_user();
        foreach ([$student, $peer] as $actor) {
            $g->enrol_user($actor->id, $course->id, 'student');
        }
        $g->enrol_user($teacher->id, $course->id, 'editingteacher');
        $g->enrol_user($outsider->id, $other->id, 'student');
        $due = time() + DAYSECS;
        $activity = $g->create_module('assign', $settings + [
            'course' => $course->id,
            'duedate' => $due,
            'allowsubmissionsfromdate' => 0,
            'grade' => 100,
        ]);
        $foreign = $g->create_module('assign', ['course' => $other->id]);
        $context = \context_module::instance($activity->cmid);
        return compact('course', 'other', 'student', 'peer', 'outsider', 'teacher', 'activity', 'foreign', 'context', 'due');
    }

    /**
     * Load a fresh Assignment object, avoiding actor-dependent cached state.
     *
     * @param \stdClass $activity Assignment record.
     * @return \assign Assignment API instance.
     */
    private function assignment(\stdClass $activity): \assign {
        return new \assign(\context_module::instance($activity->cmid), null, null);
    }

    /**
     * Capture extension-related flags and calendar records for a whole activity.
     *
     * @param int $id Assignment ID.
     * @return array Relevant persistent state.
     */
    private function extension_state(int $id): array {
        global $DB;
        return [
            $DB->get_records('assign_user_flags', ['assignment' => $id], 'id'),
            $DB->get_records('event', ['modulename' => 'assign', 'instance' => $id], 'id'),
        ];
    }

    /**
     * Authorized extension, denied self-extension and invalid targets/dates.
     */
    public function test_extension_boundaries(): void {
        global $DB;
        $f = $this->fixture();
        $id = $f['activity']->id;
        $student = $f['student']->id;
        $extension = $f['due'] + DAYSECS;
        $this->setUser($f['teacher']);
        $this->assertTrue(has_capability('mod/assign:grantextension', $f['context']));
        $assign = $this->assignment($f['activity']);
        $this->assertTrue($assign->save_user_extension($student, $extension));
        $this->assertEquals($extension, $assign->get_user_flags($student, false)->extensionduedate);
        $before = $this->extension_state($id);
        $foreignbefore = $this->extension_state($f['foreign']->id);
        $this->assertFalse($assign->save_user_extension($student, $f['due'] - 1));
        $this->assertFalse($assign->save_user_extension($f['outsider']->id, $extension));
        $this->assertEquals($before, $this->extension_state($id));
        $this->assertEquals($foreignbefore, $this->extension_state($f['foreign']->id));
        $this->setUser($f['student']);
        $denied = false;
        try {
            $this->assignment($f['activity'])->save_user_extension($student, $extension + DAYSECS);
        } catch (\required_capability_exception $e) {
            $denied = true;
        }
        $this->assertEquals($before, $this->extension_state($id), 'SECURITY_EXTENSION_STATE_CHANGED');
        $this->assertTrue($denied);
        $this->assertFalse($DB->record_exists('assign_user_flags', ['assignment' => $id, 'userid' => $f['peer']->id]));
    }

    /**
     * Anonymous marking mappings are activity-specific; reveal requires permission.
     */
    public function test_anonymous_identity_boundary(): void {
        global $DB;
        $f = $this->fixture(['blindmarking' => 1]);
        $id = $f['activity']->id;
        $assign = $this->assignment($f['activity']);
        $this->assertTrue((bool) $assign->is_blind_marking());
        $mapping = $assign->get_uniqueid_for_user($f['student']->id);
        $peer = $assign->get_uniqueid_for_user($f['peer']->id);
        $this->assertNotEquals($mapping, $peer);
        $this->assertEquals($f['student']->id, $assign->get_user_id_for_uniqueid($mapping));
        $this->assertFalse($this->assignment($f['foreign'])->get_user_id_for_uniqueid($mapping));
        $before = $DB->get_record('assign', ['id' => $id], '*', MUST_EXIST);
        $mappings = $DB->get_records('assign_user_mapping', ['assignment' => $id], 'id');
        $this->setUser($f['student']);
        $denied = false;
        try {
            $this->assignment($f['activity'])->reveal_identities();
        } catch (\required_capability_exception $e) {
            $denied = true;
        }
        $this->assertEquals($before, $DB->get_record('assign', ['id' => $id], '*', MUST_EXIST));
        $this->assertEquals($mappings, $DB->get_records('assign_user_mapping', ['assignment' => $id], 'id'));
        $this->assertTrue($denied);
        $this->setAdminUser();
        $this->assignment($f['activity'])->reveal_identities();
        $this->assertFalse((bool) $this->assignment($f['activity'])->is_blind_marking());
        $this->assertEquals(1, $DB->get_field('assign', 'revealidentities', ['id' => $id]));
    }

    /**
     * Unreleased grades are excluded from Assignment's gradebook export.
     */
    public function test_workflow_grade_export_boundary(): void {
        global $DB;
        $f = $this->fixture(['markingworkflow' => 1]);
        $assign = $this->assignment($f['activity']);
        $student = $f['student']->id;
        $peer = $f['peer']->id;
        // Trusted fixture setup uses internal APIs, not a user-facing authorization boundary.
        foreach ([$student, $peer] as $userid) {
            $assign->get_user_submission($userid, true, 0);
            $grade = $assign->get_user_grade($userid, true, 0);
            $grade->grade = 73;
            $DB->update_record('assign_grades', $grade);
            $flags = $assign->get_user_flags($userid, true);
            $flags->workflowstate = ASSIGN_MARKING_WORKFLOW_STATE_READYFORRELEASE;
            $assign->update_user_flags($flags);
        }
        $this->assertSame([], $assign->get_user_grades_for_gradebook($student));
        $this->assertSame([], $assign->get_user_grades_for_gradebook($peer));
        $flags = $assign->get_user_flags($student, false);
        $flags->workflowstate = ASSIGN_MARKING_WORKFLOW_STATE_RELEASED;
        $assign->update_user_flags($flags);
        $export = $assign->get_user_grades_for_gradebook($student);
        $this->assertArrayHasKey($student, $export);
        $this->assertEquals(73, $export[$student]->rawgrade);
        $this->assertSame([], $assign->get_user_grades_for_gradebook($peer));
        $flags->workflowstate = ASSIGN_MARKING_WORKFLOW_STATE_INREVIEW;
        $assign->update_user_flags($flags);
        $this->assertSame([], $assign->get_user_grades_for_gradebook($student));
        $this->assertEquals(73, $assign->get_user_grade($student, false, 0)->grade);
    }

    /**
     * Students cannot save grades or access release workflow transitions.
     */
    public function test_grading_capability_boundary(): void {
        global $DB;
        $f = $this->fixture(['markingworkflow' => 1]);
        $id = $f['activity']->id;
        $student = $f['student']->id;
        $before = $DB->get_records('assign_grades', ['assignment' => $id], 'id');
        $flags = $this->extension_state($id);
        $this->setUser($f['student']);
        $assign = $this->assignment($f['activity']);
        $this->assertArrayNotHasKey(
            ASSIGN_MARKING_WORKFLOW_STATE_RELEASED,
            $assign->get_marking_workflow_states_for_current_user()
        );
        $denied = false;
        try {
            $assign->save_grade($student, (object) ['grade' => 99, 'attemptnumber' => 0]);
        } catch (\required_capability_exception $e) {
            $denied = true;
        }
        $this->assertEquals($before, $DB->get_records('assign_grades', ['assignment' => $id], 'id'));
        $this->assertEquals($flags, $this->extension_state($id));
        $this->assertTrue($denied);
        $this->setAdminUser();
        $this->assertArrayHasKey(
            ASSIGN_MARKING_WORKFLOW_STATE_RELEASED,
            $this->assignment($f['activity'])->get_marking_workflow_states_for_current_user()
        );
    }
}
