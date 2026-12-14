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
 * Dynamic role and capability regression tests.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace local_qualitytest;

use PHPUnit\Framework\Attributes\CoversNothing;

/**
 * Exercise role changes and protected operations in disposable Moodle data.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversNothing]
final class role_security_test extends \advanced_testcase {
    /**
     * Create two courses and a synthetic student.
     *
     * @return array Course and actor records, role IDs.
     */
    private function fixture(): array {
        global $DB;
        $this->resetAfterTest();
        $this->setAdminUser();
        $generator = $this->getDataGenerator();
        $course = $generator->create_course();
        $other = $generator->create_course();
        $user = $generator->create_user();
        $generator->enrol_user($user->id, $course->id, 'student');
        $generator->enrol_user($user->id, $other->id, 'student');
        $student = $DB->get_field('role', 'id', ['shortname' => 'student'], MUST_EXIST);
        $editor = $DB->get_field('role', 'id', ['shortname' => 'editingteacher'], MUST_EXIST);
        return [$course, $other, $user, $student, $editor];
    }

    /**
     * Test-only protected course modification.
     *
     * @param int $courseid Course ID.
     * @param string $value Replacement summary.
     */
    private function change(int $courseid, string $value): void {
        global $DB;
        require_capability('moodle/course:update', \context_course::instance($courseid));
        $DB->set_field('course', 'summary', $value, ['id' => $courseid]);
    }

    /**
     * Require an actual denial and unchanged database state.
     *
     * @param int $courseid Course ID.
     */
    private function assert_denied_change(int $courseid): void {
        global $DB;
        $before = $DB->get_record('course', ['id' => $courseid], '*', MUST_EXIST);
        $denied = false;
        try {
            $this->change($courseid, 'Forbidden synthetic change');
        } catch (\required_capability_exception $e) {
            $denied = true;
        }
        $this->assertEquals($before, $DB->get_record('course', ['id' => $courseid], '*', MUST_EXIST));
        $this->assertTrue($denied, 'Expected course capability denial');
    }

    /**
     * A second role grants a capability; removal revokes it in the same session.
     */
    public function test_role_grant_and_revocation(): void {
        global $DB;
        [$course, $other, $user, $student, $editor] = $this->fixture();
        $context = \context_course::instance($course->id);
        $this->setUser($user);
        $this->assert_denied_change($course->id);

        $this->setAdminUser();
        role_assign($editor, $user->id, $context->id);
        $this->setUser($user);
        $this->change($course->id, 'Granted synthetic change');
        $this->assertSame('Granted synthetic change', $DB->get_field('course', 'summary', ['id' => $course->id]));
        $this->assert_denied_change($other->id);

        // Trusted fixture setup simulates role removal while retaining the actor.
        role_unassign($editor, $user->id, $context->id);
        $this->assert_denied_change($course->id);
        $this->assertTrue(is_enrolled($context, $user));
        $this->assertFalse($DB->record_exists('role_assignments', [
            'roleid' => $editor,
            'userid' => $user->id,
            'contextid' => $context->id,
        ]));
    }

    /**
     * Course-specific allow, prevent and prohibit must respect role combination.
     */
    public function test_context_overrides_and_prohibit(): void {
        global $DB;
        [$course, $other, $user, $student, $editor] = $this->fixture();
        $context = \context_course::instance($course->id);
        assign_capability('moodle/course:update', CAP_ALLOW, $student, $context->id, true);
        $this->setUser($user);
        $this->change($course->id, 'Local override');
        $this->assertSame('Local override', $DB->get_field('course', 'summary', ['id' => $course->id]));
        $this->assert_denied_change($other->id);

        $this->setAdminUser();
        assign_capability('moodle/course:update', CAP_PREVENT, $student, $context->id, true);
        $this->setUser($user);
        $this->assert_denied_change($course->id);

        $this->setAdminUser();
        role_assign($editor, $user->id, $context->id);
        assign_capability('moodle/course:update', CAP_ALLOW, $editor, $context->id, true);
        $this->setUser($user);
        $this->change($course->id, 'Combined role allow');
        $this->assertSame('Combined role allow', $DB->get_field('course', 'summary', ['id' => $course->id]));

        $this->setAdminUser();
        assign_capability('moodle/course:update', CAP_PROHIBIT, $student, $context->id, true);
        $this->setUser($user);
        $this->assert_denied_change($course->id);
        $this->assert_denied_change($other->id);
    }

    /**
     * Test-only role assignment boundary: capability and assignable target role.
     *
     * @param int $roleid Target role.
     * @param int $userid Target user.
     * @param \context $context Target context.
     */
    private function protected_assignment(int $roleid, int $userid, \context $context): void {
        require_capability('moodle/role:assign', $context);
        if (!array_key_exists($roleid, get_assignable_roles($context))) {
            throw new \moodle_exception('nopermissions', 'error');
        }
        role_assign($roleid, $userid, $context->id);
    }

    /**
     * Students cannot grant themselves elevated privileges.
     */
    public function test_self_elevation_denied(): void {
        global $DB;
        [$course, $other, $user, $student, $editor] = $this->fixture();
        $context = \context_course::instance($course->id);
        $filter = ['userid' => $user->id, 'contextid' => $context->id];
        $before = $DB->get_records('role_assignments', $filter, 'id');
        $this->setUser($user);
        $denied = false;
        try {
            $this->protected_assignment($editor, $user->id, $context);
        } catch (\required_capability_exception $e) {
            $denied = true;
        }
        $this->assertEquals($before, $DB->get_records('role_assignments', $filter, 'id'));
        $this->assertTrue($denied);
        $this->assert_denied_change($course->id);

        $this->setAdminUser();
        $this->protected_assignment($editor, $user->id, $context);
        $this->assertTrue($DB->record_exists('role_assignments', $filter + ['roleid' => $editor]));
        $this->setUser($user);
        $this->change($course->id, 'Administrator granted role');
        $this->assertSame('Administrator granted role', $DB->get_field('course', 'summary', ['id' => $course->id]));
    }

    /**
     * Even a course editor cannot perform a system-only configuration operation.
     */
    public function test_administrative_boundary(): void {
        [$course, $other, $user, $student, $editor] = $this->fixture();
        role_assign($editor, $user->id, \context_course::instance($course->id)->id);
        $this->setUser($user);
        $before = get_config('local_qualitytest', 'synthetic_admin_probe');
        $denied = false;
        try {
            $this->protected_config_change();
        } catch (\required_capability_exception $e) {
            $denied = true;
        }
        $this->assertSame($before, get_config('local_qualitytest', 'synthetic_admin_probe'));
        $this->assertTrue($denied);
        $this->setAdminUser();
        $this->protected_config_change();
        $this->assertSame('synthetic', get_config('local_qualitytest', 'synthetic_admin_probe'));
    }

    /**
     * Test-only configuration operation guarded at system context.
     */
    private function protected_config_change(): void {
        require_capability('moodle/site:config', \context_system::instance());
        set_config('synthetic_admin_probe', 'synthetic', 'local_qualitytest');
    }
}
