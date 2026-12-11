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
 * Dynamic security architecture pilot using disposable PHPUnit data.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace local_qualitytest;

use PHPUnit\Framework\Attributes\CoversNothing;

/**
 * Test the synthetic fixture and the ability to detect missing access enforcement.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversNothing]
final class security_fixture_test extends \advanced_testcase {
    /**
     * Create two courses, distinct groups and synthetic actors.
     *
     * @return array Fixture records, generated afresh for each test.
     */
    private function fixture(): array {
        $this->resetAfterTest();
        $generator = $this->getDataGenerator();
        $course = $generator->create_course(['groupmode' => SEPARATEGROUPS]);
        $othercourse = $generator->create_course();
        $owner = $generator->create_user();
        $peer = $generator->create_user();
        $outsider = $generator->create_user();
        $editor = $generator->create_user();
        $reader = $generator->create_user();
        $unenrolled = $generator->create_user();

        $generator->enrol_user($owner->id, $course->id, 'student');
        $generator->enrol_user($peer->id, $course->id, 'student');
        $generator->enrol_user($outsider->id, $othercourse->id, 'student');
        $generator->enrol_user($editor->id, $course->id, 'editingteacher');
        $generator->enrol_user($reader->id, $course->id, 'teacher');
        $group = $generator->create_group(['courseid' => $course->id]);
        $othergroup = $generator->create_group(['courseid' => $course->id]);
        $generator->create_group_member(['groupid' => $group->id, 'userid' => $owner->id]);
        $generator->create_group_member(['groupid' => $othergroup->id, 'userid' => $peer->id]);
        $assignment = $generator->create_module('assign', ['course' => $course->id]);
        $otherassignment = $generator->create_module('assign', ['course' => $othercourse->id]);

        return compact(
            'course',
            'othercourse',
            'owner',
            'peer',
            'outsider',
            'editor',
            'reader',
            'unenrolled',
            'group',
            'othergroup',
            'assignment',
            'otherassignment'
        );
    }

    /**
     * Synthetic operation, available only in this test class.
     *
     * @param int $courseid Target course.
     * @param string $summary Synthetic replacement value.
     */
    private function protected_change(int $courseid, string $summary): void {
        global $DB;
        $context = \context_course::instance($courseid);
        require_capability('moodle/course:update', $context);
        $DB->set_field('course', 'summary', $summary, ['id' => $courseid]);
    }

    /**
     * Verify that the environment really has separate actors and resources.
     */
    public function test_fixture_topology(): void {
        $f = $this->fixture();
        $context = \context_course::instance($f['course']->id);
        $othercontext = \context_course::instance($f['othercourse']->id);
        $this->assertTrue(is_enrolled($context, $f['owner']));
        $this->assertTrue(is_enrolled($context, $f['peer']));
        $this->assertFalse(is_enrolled($context, $f['outsider']));
        $this->assertTrue(is_enrolled($othercontext, $f['outsider']));
        $this->assertFalse(is_enrolled($context, $f['unenrolled']));
        $this->assertTrue(groups_is_member($f['group']->id, $f['owner']->id));
        $this->assertFalse(groups_is_member($f['group']->id, $f['peer']->id));
        $this->assertTrue(groups_is_member($f['othergroup']->id, $f['peer']->id));
        $this->assertNotSame($f['assignment']->id, $f['otherassignment']->id);
        $this->assertSame($f['course']->id, $f['assignment']->course);
        $this->assertSame($f['othercourse']->id, $f['otherassignment']->course);
        $this->setUser($f['editor']);
        $this->assertTrue(has_capability('moodle/course:update', $context));
        $this->assertFalse(has_capability('moodle/course:update', $othercontext));
        $this->setUser($f['reader']);
        $this->assertFalse(has_capability('moodle/course:update', $context));
    }

    /**
     * Positive control: the authorized instructor can change the target.
     */
    public function test_allowed_change(): void {
        global $DB;
        $f = $this->fixture();
        $this->setUser($f['editor']);
        $this->protected_change($f['course']->id, 'Synthetic authorized value');
        $actual = $DB->get_field('course', 'summary', ['id' => $f['course']->id], MUST_EXIST);
        $this->assertSame('Synthetic authorized value', $actual);
    }

    /**
     * Negative control: rejected requests must not alter the target record.
     */
    public function test_denied_change(): void {
        global $DB;
        $f = $this->fixture();
        $id = $f['course']->id;
        $before = $DB->get_field('course', 'summary', ['id' => $id], MUST_EXIST);
        foreach (['owner', 'peer', 'outsider', 'reader', 'unenrolled'] as $actor) {
            $this->setUser($f[$actor]);
            $denied = false;
            try {
                $this->protected_change($id, 'Synthetic forbidden value');
            } catch (\required_capability_exception $e) {
                $denied = true;
            }
            $actual = $DB->get_field('course', 'summary', ['id' => $id], MUST_EXIST);
            $this->assertSame($before, $actual, 'SECURITY_FIXTURE_DENIED_WRITE_CHANGED_RECORD');
            $this->assertTrue($denied, 'Expected capability rejection');
        }
    }
}
