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
 * Regression tests for external API contracts.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace local_qualitytest;

use core\exception\invalid_response_exception;
use core_external\external_api;
use core_external\external_function_parameters;
use core_external\external_single_structure;
use core_external\external_value;
use PHPUnit\Framework\Attributes\CoversNothing;

/**
 * Exercise Moodle external parameter and response validation using synthetic data.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversNothing]
final class external_contract_test extends \advanced_testcase {
    /**
     * Declare the input contract for a synthetic course summary operation.
     *
     * @return external_function_parameters Input schema.
     */
    private function parameters(): external_function_parameters {
        return new external_function_parameters([
            'courseid' => new external_value(PARAM_INT, 'Course identifier', VALUE_REQUIRED, null, NULL_NOT_ALLOWED),
            'summary' => new external_value(PARAM_TEXT, 'Summary', VALUE_REQUIRED, null, NULL_NOT_ALLOWED),
        ]);
    }

    /**
     * Example operation, deliberately not registered as a web service.
     *
     * @param array $input Request arguments.
     * @return array Minimal response.
     */
    private function save_summary(array $input): array {
        global $DB;
        $params = external_api::validate_parameters($this->parameters(), $input);
        $context = \context_course::instance($params['courseid']);
        external_api::validate_context($context);
        require_capability('moodle/course:update', $context);
        $DB->set_field('course', 'summary', $params['summary'], ['id' => $params['courseid']]);
        return ['saved' => true];
    }

    /**
     * Reject invalid parameter shapes before modifying a record.
     */
    public function test_parameter_contract(): void {
        global $DB;
        $this->resetAfterTest();
        $this->setAdminUser();
        $course = $this->getDataGenerator()->create_course(['summary' => 'Original summary']);
        $before = $DB->get_record('course', ['id' => $course->id], '*', MUST_EXIST);
        $valid = ['courseid' => $course->id, 'summary' => 'Revised summary'];
        $invalid = [
            ['courseid' => $course->id],
            ['courseid' => 'not an integer', 'summary' => 'Revised summary'],
            ['courseid' => [$course->id], 'summary' => 'Revised summary'],
            ['courseid' => $course->id, 'summary' => null],
            $valid + ['unexpected' => 'Synthetic extra field'],
        ];
        foreach ($invalid as $input) {
            $rejected = false;
            try {
                $this->save_summary($input);
            } catch (\invalid_parameter_exception $e) {
                $rejected = true;
            }
            $this->assertTrue($rejected);
            $this->assertEquals($before, $DB->get_record('course', ['id' => $course->id], '*', MUST_EXIST));
        }
        $this->assertEquals($valid, external_api::validate_parameters($this->parameters(), $valid));
    }

    /**
     * Check a positive editor operation and preserve records for denied students.
     */
    public function test_context_and_permissions(): void {
        global $DB;
        $this->resetAfterTest();
        $this->setAdminUser();
        $generator = $this->getDataGenerator();
        $course = $generator->create_course(['summary' => 'Original summary']);
        $other = $generator->create_course(['summary' => 'Independent summary']);
        $editor = $generator->create_user();
        $student = $generator->create_user();
        $generator->enrol_user($editor->id, $course->id, 'editingteacher');
        $generator->enrol_user($student->id, $course->id, 'student');
        $this->setUser($editor);
        try {
            external_api::set_context_restriction(\context_course::instance($course->id));
            $this->assertSame(['saved' => true], $this->save_summary([
                'courseid' => $course->id,
                'summary' => 'Authorized summary',
            ]));
            $before = $DB->get_record('course', ['id' => $course->id], '*', MUST_EXIST);
            $this->assertEquals('Authorized summary', $before->summary);
            $foreignbefore = $DB->get_record('course', ['id' => $other->id], '*', MUST_EXIST);
            $denied = false;
            try {
                $this->save_summary(['courseid' => $other->id, 'summary' => 'Unapproved summary']);
            } catch (\core_external\restricted_context_exception $e) {
                $denied = true;
            }
            $this->assertTrue($denied);
            $this->assertEquals($foreignbefore, $DB->get_record('course', ['id' => $other->id], '*', MUST_EXIST));
            $this->setUser($student);
            $denied = false;
            try {
                $this->save_summary(['courseid' => $course->id, 'summary' => 'Unapproved summary']);
            } catch (\required_capability_exception $e) {
                $denied = true;
            }
            $this->assertTrue($denied);
            $this->assertEquals($before, $DB->get_record('course', ['id' => $course->id], '*', MUST_EXIST));
        } finally {
            external_api::set_context_restriction(null);
        }
    }

    /**
     * Check the declared output contract and rejection of malformed responses.
     */
    public function test_response_contract(): void {
        $schema = new external_single_structure([
            'saved' => new external_value(PARAM_BOOL, 'Result', VALUE_REQUIRED, null, NULL_NOT_ALLOWED),
            'count' => new external_value(PARAM_INT, 'Count', VALUE_REQUIRED, null, NULL_NOT_ALLOWED),
        ]);
        $this->assertSame(
            ['saved' => true, 'count' => 1],
            external_api::clean_returnvalue($schema, ['saved' => true, 'count' => 1, 'internal' => 'Synthetic note'])
        );
        foreach ([['saved' => true], ['saved' => true, 'count' => ['invalid']]] as $response) {
            $rejected = false;
            try {
                external_api::clean_returnvalue($schema, $response);
            } catch (invalid_response_exception $e) {
                $rejected = true;
            }
            $this->assertTrue($rejected);
        }
    }
}
