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
 * Dynamic context, group and ownership regression tests.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace local_qualitytest;

use PHPUnit\Framework\Attributes\CoversNothing;

/**
 * Exercise a test-only policy over real synthetic assignment submission records.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversNothing]
final class boundary_security_test extends \advanced_testcase {
    /**
     * Create independent courses, activities, groups, actors and target records.
     *
     * @return array Synthetic fixture.
     */
    private function fixture(): array {
        global $DB;
        $this->resetAfterTest();
        $this->setAdminUser();
        $g = $this->getDataGenerator();
        $course = $g->create_course(['groupmode' => SEPARATEGROUPS, 'groupmodeforce' => 1]);
        $other = $g->create_course();
        $owner = $g->create_user();
        $samegroup = $g->create_user();
        $peer = $g->create_user();
        $outsider = $g->create_user();
        $teacher = $g->create_user();
        foreach ([$owner, $samegroup, $peer] as $user) {
            $g->enrol_user($user->id, $course->id, 'student');
        }
        $g->enrol_user($outsider->id, $other->id, 'student');
        $g->enrol_user($teacher->id, $course->id, 'teacher');
        $group = $g->create_group(['courseid' => $course->id]);
        $second = $g->create_group(['courseid' => $course->id]);
        foreach ([$owner, $samegroup, $teacher] as $user) {
            $g->create_group_member(['groupid' => $group->id, 'userid' => $user->id]);
        }
        $g->create_group_member(['groupid' => $second->id, 'userid' => $peer->id]);
        $activity = $g->create_module('assign', ['course' => $course->id, 'groupmode' => SEPARATEGROUPS]);
        $sibling = $g->create_module('assign', ['course' => $course->id, 'groupmode' => SEPARATEGROUPS]);
        $foreign = $g->create_module('assign', ['course' => $other->id]);
        $role = $DB->get_field('role', 'id', ['shortname' => 'teacher'], MUST_EXIST);
        $context = \context_module::instance($activity->cmid);
        assign_capability('moodle/site:accessallgroups', CAP_PROHIBIT, $role, $context->id, true);
        // Seed only disposable submission metadata; no actual academic work or feedback.
        $records = [];
        $targets = [
            'owner' => [$activity, $owner],
            'peer' => [$activity, $peer],
            'sibling' => [$sibling, $owner],
            'foreign' => [$foreign, $outsider],
        ];
        foreach ($targets as $key => [$assignment, $user]) {
            $records[$key] = $DB->insert_record('assign_submission', (object) [
                'assignment' => $assignment->id,
                'userid' => $user->id,
                'timecreated' => time(),
                'timemodified' => time(),
                'status' => 'draft',
                'groupid' => 0,
                'attemptnumber' => 0,
                'latest' => 1,
            ]);
        }
        return compact('course', 'other', 'owner', 'samegroup', 'peer', 'outsider', 'teacher', 'activity', 'records', 'role');
    }

    /**
     * Resolve the authoritative activity and enforce an example resource policy.
     *
     * @param int $cmid Requested course module.
     * @param int $submissionid Requested submission.
     * @return \stdClass Authorized synthetic record.
     */
    private function protected_read(int $cmid, int $submissionid): \stdClass {
        global $DB, $USER;
        $cm = get_coursemodule_from_id('assign', $cmid, 0, false, MUST_EXIST);
        $context = \context_module::instance($cm->id);
        if (!is_enrolled($context, $USER, '', true)) {
            throw new \moodle_exception('nopermissions', 'error');
        }
        require_capability('mod/assign:view', $context);
        $record = $DB->get_record('assign_submission', ['id' => $submissionid], '*', MUST_EXIST);
        if ((int) $record->assignment !== (int) $cm->instance) {
            throw new \moodle_exception('nopermissions', 'error');
        }
        if ((int) $record->userid === (int) $USER->id) {
            return $record;
        }
        require_capability('mod/assign:grade', $context);
        $groupmode = (int) groups_get_activity_groupmode($cm);
        if ($groupmode === SEPARATEGROUPS && !has_capability('moodle/site:accessallgroups', $context)) {
            $allowed = groups_get_activity_allowed_groups($cm, $USER->id);
            $targetgroups = groups_get_all_groups($cm->course, $record->userid, $cm->groupingid);
            if (!array_intersect_key($allowed, $targetgroups)) {
                throw new \moodle_exception('nopermissions', 'error');
            }
        }
        return $record;
    }

    /**
     * Test-only metadata modification, after the same resource checks.
     *
     * @param int $cmid Requested course module.
     * @param int $submissionid Requested submission.
     */
    private function protected_change(int $cmid, int $submissionid): void {
        global $DB;
        $record = $this->protected_read($cmid, $submissionid);
        $DB->set_field('assign_submission', 'timemodified', $record->timemodified + 1, ['id' => $record->id]);
    }

    /**
     * Verify both denial and unchanged target metadata.
     *
     * @param int $cmid Requested course module.
     * @param int $submissionid Requested submission.
     */
    private function assert_denied(int $cmid, int $submissionid): void {
        global $DB;
        $before = $DB->get_record('assign_submission', ['id' => $submissionid], '*', MUST_EXIST);
        $denied = false;
        try {
            $this->protected_read($cmid, $submissionid);
        } catch (\moodle_exception $e) {
            $denied = $e instanceof \required_capability_exception || $e->errorcode === 'nopermissions';
        }
        $this->assertTrue($denied, 'Expected resource read denial');
        $denied = false;
        try {
            $this->protected_change($cmid, $submissionid);
        } catch (\moodle_exception $e) {
            $denied = $e instanceof \required_capability_exception || $e->errorcode === 'nopermissions';
        }
        $this->assertEquals($before, $DB->get_record('assign_submission', ['id' => $submissionid], '*', MUST_EXIST));
        $this->assertTrue($denied, 'Expected resource write denial');
    }

    /**
     * Owner access does not imply peer access, even in the same group.
     */
    public function test_ownership_boundary(): void {
        global $DB;
        $f = $this->fixture();
        $cmid = $f['activity']->cmid;
        $id = $f['records']['owner'];
        $this->setUser($f['owner']);
        $before = $this->protected_read($cmid, $id);
        $this->assertEquals($id, $before->id);
        $this->protected_change($cmid, $id);
        $this->assertEquals($before->timemodified + 1, $DB->get_field('assign_submission', 'timemodified', ['id' => $id]));
        foreach (['samegroup', 'peer', 'outsider'] as $actor) {
            $this->setUser($f[$actor]);
            $this->assert_denied($cmid, $id);
        }
    }

    /**
     * An otherwise authorized owner cannot substitute another activity's record ID.
     */
    public function test_activity_binding(): void {
        $f = $this->fixture();
        $cmid = $f['activity']->cmid;
        $this->setUser($f['owner']);
        $this->assertEquals($f['records']['owner'], $this->protected_read($cmid, $f['records']['owner'])->id);
        $this->assert_denied($cmid, $f['records']['sibling']);
        $this->setUser($f['teacher']);
        $this->assert_denied($cmid, $f['records']['foreign']);
    }

    /**
     * A grader without all-groups access is restricted to the assigned group.
     */
    public function test_group_boundary(): void {
        global $DB;
        $f = $this->fixture();
        $cmid = $f['activity']->cmid;
        $context = \context_module::instance($cmid);
        $this->setUser($f['teacher']);
        $this->assertTrue(has_capability('mod/assign:grade', $context));
        $this->assertFalse(has_capability('moodle/site:accessallgroups', $context));
        $cm = get_coursemodule_from_id('assign', $cmid, 0, false, MUST_EXIST);
        $this->assertSame(SEPARATEGROUPS, (int) groups_get_activity_groupmode($cm), 'Fixture must use separate groups');
        $allowed = groups_get_activity_allowed_groups($cm, $f['teacher']->id);
        $ownergroups = groups_get_all_groups($cm->course, $f['owner']->id, $cm->groupingid);
        $peergroups = groups_get_all_groups($cm->course, $f['peer']->id, $cm->groupingid);
        $this->assertNotEmpty(array_intersect_key($allowed, $ownergroups));
        $this->assertEmpty(array_intersect_key($allowed, $peergroups));
        $id = $f['records']['owner'];
        $before = $this->protected_read($cmid, $id);
        $this->protected_change($cmid, $id);
        $this->assertEquals($before->timemodified + 1, $DB->get_field('assign_submission', 'timemodified', ['id' => $id]));
        $this->assert_denied($cmid, $f['records']['peer']);

        $this->setAdminUser();
        assign_capability('moodle/site:accessallgroups', CAP_ALLOW, $f['role'], $context->id, true);
        $this->setUser($f['teacher']);
        $this->assertTrue(has_capability('moodle/site:accessallgroups', $context));
        $this->assertEquals($f['records']['peer'], $this->protected_read($cmid, $f['records']['peer'])->id);
    }
}
