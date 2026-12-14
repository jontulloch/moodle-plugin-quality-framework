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

    /**
     * Invoke the protected native attempt routine in PHPUnit only.
     *
     * This exercises its internal capability check, not the public HTTP controller.
     *
     * @param \assign $assign Assignment instance.
     * @param int $userid Target student.
     * @return bool Whether the attempt was created.
     */
    private function invoke_add_attempt(\assign $assign, int $userid): bool {
        $method = new \ReflectionMethod(\assign::class, 'add_attempt');
        return $method->invoke($assign, $userid);
    }

    /**
     * Reopen only with grading permission and preserve prior attempts.
     */
    public function test_attempt_integrity(): void {
        global $DB;
        $f = $this->fixture(['maxattempts' => 2]);
        $id = $f['activity']->id;
        $student = $f['student']->id;
        $assign = $this->assignment($f['activity']);
        $original = $assign->get_user_submission($student, true, 0);
        $peer = $assign->get_user_submission($f['peer']->id, true, 0);
        $grade = $assign->get_user_grade($student, true, 0);
        $before = $DB->get_records('assign_submission', ['assignment' => $id], 'id');
        $this->setUser($f['student']);
        $denied = false;
        try {
            $this->invoke_add_attempt($this->assignment($f['activity']), $student);
        } catch (\required_capability_exception $e) {
            $denied = true;
        }
        $this->assertEquals($before, $DB->get_records('assign_submission', ['assignment' => $id], 'id'));
        $this->assertTrue($denied);
        $this->setUser($f['teacher']);
        $assign = $this->assignment($f['activity']);
        $this->assertTrue($this->invoke_add_attempt($assign, $student));
        $latest = $assign->get_user_submission($student, false);
        $this->assertEquals(1, $latest->attemptnumber);
        $this->assertEquals(ASSIGN_SUBMISSION_STATUS_REOPENED, $latest->status);
        $this->assertNotEquals($original->id, $latest->id);
        $original->latest = 0;
        $this->assertEquals($original, $DB->get_record('assign_submission', ['id' => $original->id]));
        $this->assertEquals($peer, $DB->get_record('assign_submission', ['id' => $peer->id]));
        $this->assertEquals($grade, $DB->get_record('assign_grades', ['id' => $grade->id]));
        $after = $DB->get_records('assign_submission', ['assignment' => $id], 'id');
        $this->assertFalse($this->invoke_add_attempt($assign, $student));
        $this->assertEquals($after, $DB->get_records('assign_submission', ['assignment' => $id], 'id'));
    }

    /**
     * Granting an extension emits an event attributed to the correct actors.
     */
    public function test_extension_audit_event(): void {
        $f = $this->fixture();
        $this->setUser($f['teacher']);
        $sink = $this->redirectEvents();
        try {
            $this->assertTrue($this->assignment($f['activity'])->save_user_extension(
                $f['student']->id,
                $f['due'] + DAYSECS
            ));
            $events = array_values(array_filter(
                $sink->get_events(),
                static fn($event) => $event instanceof \mod_assign\event\extension_granted
            ));
            $this->assertCount(1, $events);
            $this->assertEquals($f['teacher']->id, $events[0]->userid);
            $this->assertEquals($f['student']->id, $events[0]->relateduserid);
            $this->assertEquals($f['context']->id, $events[0]->contextid);
            $this->assertEquals($f['activity']->id, $events[0]->objectid);
            $sink->clear();
            $this->setUser($f['student']);
            $denied = false;
            try {
                $this->assignment($f['activity'])->save_user_extension($f['student']->id, $f['due'] + 2 * DAYSECS);
            } catch (\required_capability_exception $e) {
                $denied = true;
            }
            $this->assertTrue($denied);
            $this->assertEmpty(array_filter(
                $sink->get_events(),
                static fn($event) => $event instanceof \mod_assign\event\extension_granted
            ));
        } finally {
            $sink->close();
        }
    }

    /**
     * Example guarded rubric update, mirroring the native editor capability.
     *
     * @param \context_module $context Target activity.
     * @param string $name New definition name.
     */
    private function rename_rubric(\context_module $context, string $name): void {
        require_capability('moodle/grade:managegradingforms', $context);
        $controller = get_grading_manager($context, 'mod_assign', 'submission')->get_controller('rubric');
        $definition = $controller->get_definition_for_editing();
        $definition->name = $name;
        $controller->update_definition($definition);
    }

    /**
     * Rubric changes require permission and remain scoped to the selected activity.
     */
    public function test_rubric_definition_boundary(): void {
        global $CFG, $DB;
        $f = $this->fixture();
        require_once($CFG->dirroot . '/grade/grading/lib.php');
        $generator = $this->getDataGenerator()->get_plugin_generator('gradingform_rubric');
        $foreigncontext = \context_module::instance($f['foreign']->cmid);
        $criteria = ['Evidence' => ['Not demonstrated' => 0, 'Demonstrated' => 4]];
        $local = $generator->create_instance(
            $f['context'],
            'mod_assign',
            'submission',
            'Local rubric',
            'Synthetic',
            $criteria
        );
        $foreign = $generator->create_instance(
            $foreigncontext,
            'mod_assign',
            'submission',
            'Foreign rubric',
            'Synthetic',
            $criteria
        );
        $localid = $local->get_definition()->id;
        $foreignid = $foreign->get_definition()->id;
        $before = $DB->get_records('grading_definitions', [], 'id');
        $criterionbefore = $DB->get_records('gradingform_rubric_criteria', [], 'id');
        $levelbefore = $DB->get_records('gradingform_rubric_levels', [], 'id');
        $this->setUser($f['student']);
        $denied = false;
        try {
            $this->rename_rubric($f['context'], 'Unauthorized');
        } catch (\required_capability_exception $e) {
            $denied = true;
        }
        $this->assertEquals($before, $DB->get_records('grading_definitions', [], 'id'), 'SECURITY_RUBRIC_CHANGED');
        $this->assertTrue($denied);
        $this->setUser($f['teacher']);
        $this->rename_rubric($f['context'], 'Authorized');
        $this->assertEquals('Authorized', $DB->get_field('grading_definitions', 'name', ['id' => $localid]));
        $denied = false;
        try {
            $this->rename_rubric($foreigncontext, 'Unauthorized foreign');
        } catch (\required_capability_exception $e) {
            $denied = true;
        }
        $this->assertEquals($before[$foreignid], $DB->get_record('grading_definitions', ['id' => $foreignid]));
        $this->assertTrue($denied);
        $this->assertEquals($criterionbefore, $DB->get_records('gradingform_rubric_criteria', [], 'id'));
        $this->assertEquals($levelbefore, $DB->get_records('gradingform_rubric_levels', [], 'id'));
    }

    /**
     * Reject missing and foreign rubric levels using native validation.
     */
    public function test_rubric_selection_integrity(): void {
        global $CFG, $DB;
        $f = $this->fixture();
        require_once($CFG->dirroot . '/grade/grading/lib.php');
        $generator = $this->getDataGenerator()->get_plugin_generator('gradingform_rubric');
        $local = $generator->get_test_rubric($f['context'], 'mod_assign', 'submission');
        $foreigncontext = \context_module::instance($f['foreign']->cmid);
        $foreign = $generator->get_test_rubric($foreigncontext, 'mod_assign', 'submission');
        $assign = $this->assignment($f['activity']);
        $grade = $assign->get_user_grade($f['student']->id, true, 0);
        $this->setUser($f['teacher']);
        $instance = $local->get_or_create_instance(0, $f['teacher']->id, $grade->id);
        $valid = $generator->get_test_form_data($local, $grade->id, 2, 'Synthetic', 1, 'Synthetic');
        $this->assertTrue($instance->validate_grading_element($valid));
        $criterionid = array_key_first($valid['criteria']);
        $invalid = $valid;
        unset($invalid['criteria'][$criterionid]);
        $before = $DB->get_records('gradingform_rubric_fillings', [], 'id');
        $this->assertFalse($instance->validate_grading_element($invalid));
        $foreigncriteria = $foreign->get_definition()->rubric_criteria;
        $foreigncriterion = reset($foreigncriteria);
        $invalid = $valid;
        $invalid['criteria'][$criterionid]['levelid'] = array_key_first($foreigncriterion['levels']);
        $this->assertFalse($instance->validate_grading_element($invalid));
        $this->assertEquals($before, $DB->get_records('gradingform_rubric_fillings', [], 'id'));
        $this->assertTrue($instance->validate_grading_element($valid));
    }

    /**
     * Native Assignment grade saving respects gradebook overrides and locks.
     */
    public function test_gradebook_protected_values(): void {
        global $CFG, $DB;
        $f = $this->fixture();
        require_once($CFG->libdir . '/gradelib.php');
        $student = $f['student']->id;
        $assign = $this->assignment($f['activity']);
        $assign->get_user_submission($student, true, 0);
        $this->setUser($f['teacher']);
        $assign = $this->assignment($f['activity']);
        $data = (object) ['grade' => 65, 'attemptnumber' => 0, 'sendstudentnotifications' => false];
        $this->assertTrue($assign->save_grade($student, $data));
        $this->assertEquals(65, $assign->get_user_grade($student, false, 0)->grade);
        $item = \grade_item::fetch([
            'courseid' => $f['course']->id,
            'itemtype' => 'mod',
            'itemmodule' => 'assign',
            'iteminstance' => $f['activity']->id,
        ]);
        $this->assertNotFalse($item);
        $book = \grade_grade::fetch(['itemid' => $item->id, 'userid' => $student]);
        $this->assertNotFalse($book);
        // Trusted setup represents an existing gradebook override, not a permission check.
        $book->finalgrade = 81;
        $book->update();
        $this->assertTrue($book->set_overridden(true));
        $this->assertTrue($this->assignment($f['activity'])->grading_disabled($student));
        $data->grade = 99;
        $this->assertTrue($this->assignment($f['activity'])->save_grade($student, $data));
        $this->assertEquals(65, $this->assignment($f['activity'])->get_user_grade($student, false, 0)->grade);
        $this->assertEquals(81, $DB->get_field('grade_grades', 'finalgrade', ['id' => $book->id]));
        // Isolate lock from override using trusted fixture state.
        $book = \grade_grade::fetch(['id' => $book->id]);
        $book->set_overridden(false, false);
        $book->locked = time();
        $book->update();
        $this->assertTrue($this->assignment($f['activity'])->grading_disabled($student));
        $this->assertTrue($this->assignment($f['activity'])->save_grade($student, $data));
        $this->assertEquals(65, $this->assignment($f['activity'])->get_user_grade($student, false, 0)->grade);
        $this->assertEquals(81, $DB->get_field('grade_grades', 'finalgrade', ['id' => $book->id]));
    }

    /**
     * Rubric drafts for distinct grade records remain independently associated.
     */
    public function test_rubric_draft_associations(): void {
        global $CFG, $DB, $USER;
        $f = $this->fixture();
        require_once($CFG->dirroot . '/grade/grading/lib.php');
        $generator = $this->getDataGenerator()->get_plugin_generator('gradingform_rubric');
        $local = $generator->get_test_rubric($f['context'], 'mod_assign', 'submission');
        $foreigncontext = \context_module::instance($f['foreign']->cmid);
        $foreign = $generator->get_test_rubric($foreigncontext, 'mod_assign', 'submission');
        $assign = $this->assignment($f['activity']);
        $student = $assign->get_user_grade($f['student']->id, true, 0);
        $peer = $assign->get_user_grade($f['peer']->id, true, 0);
        $other = $this->assignment($f['foreign'])->get_user_grade($f['outsider']->id, true, 0);
        $this->setUser($f['teacher']);
        $first = $local->get_or_create_instance(0, $f['teacher']->id, $student->id);
        $before = $DB->get_record('grading_instances', ['id' => $first->get_id()], '*', MUST_EXIST);
        $second = $local->get_or_create_instance(0, $f['teacher']->id, $peer->id);
        $this->assertNotEquals($first->get_id(), $second->get_id());
        $this->assertEquals($student->id, $first->get_data('itemid'));
        $this->assertEquals($peer->id, $second->get_data('itemid'));
        $this->assertEquals($local->get_definition()->id, $first->get_data('definitionid'));
        $this->assertEquals($local->get_definition()->id, $second->get_data('definitionid'));
        $this->assertEquals($f['teacher']->id, $second->get_data('raterid'));
        // Trusted administrator creates a separate draft in the other activity.
        $this->setAdminUser();
        $third = $foreign->get_or_create_instance(0, $USER->id, $other->id);
        $this->assertNotEquals($first->get_id(), $third->get_id());
        $this->assertEquals($other->id, $third->get_data('itemid'));
        $this->assertEquals($foreign->get_definition()->id, $third->get_data('definitionid'));
        $this->assertEquals($before, $DB->get_record('grading_instances', ['id' => $first->get_id()]));
    }
}
