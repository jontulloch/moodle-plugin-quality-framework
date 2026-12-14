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
 * Simulated integration response regression tests.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace local_qualitytest;

use PHPUnit\Framework\Attributes\CoversNothing;

/**
 * Test deterministic imports without network access or institutional information.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversNothing]
final class integration_response_test extends \advanced_testcase {
    /**
     * Import a synthetic course label from a simulated provider.
     *
     * The callable is a test double, not a network client. Validate the full
     * response before applying an idempotent update to a trusted local target.
     *
     * @param int $courseid Local target selected by trusted fixture setup.
     * @param callable $provider Simulated provider.
     * @return string Outcome.
     */
    private function import_label(int $courseid, callable $provider): string {
        global $DB;
        try {
            $response = $provider();
        } catch (\RuntimeException $e) {
            return 'unavailable';
        }
        if ($response['status'] !== 200) {
            return 'unavailable';
        }
        if (!is_string($response['body']) || strlen($response['body']) > 4096) {
            return 'invalid';
        }
        try {
            $data = json_decode($response['body'], true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            return 'invalid';
        }
        if (
            !is_array($data) || count($data) !== 1 || !isset($data['label']) ||
            !is_string($data['label']) || !in_array($data['label'], ['Pending', 'Reviewed'], true)
        ) {
            return 'invalid';
        }
        $current = $DB->get_field('course', 'summary', ['id' => $courseid], MUST_EXIST);
        if ($current === $data['label']) {
            return 'unchanged';
        }
        $DB->set_field('course', 'summary', $data['label'], ['id' => $courseid]);
        return 'updated';
    }

    /**
     * Valid import, repeated delivery and independent course preservation.
     */
    public function test_success_and_repeat_delivery(): void {
        global $DB;
        $this->resetAfterTest();
        $this->setAdminUser();
        $course = $this->getDataGenerator()->create_course(['summary' => 'Pending']);
        $other = $this->getDataGenerator()->create_course(['summary' => 'Independent']);
        $otherbefore = $DB->get_record('course', ['id' => $other->id], '*', MUST_EXIST);
        $provider = static fn() => ['status' => 200, 'body' => '{"label":"Reviewed"}'];
        $this->assertSame('updated', $this->import_label($course->id, $provider));
        $after = $DB->get_record('course', ['id' => $course->id], '*', MUST_EXIST);
        $this->assertSame('Reviewed', $after->summary);
        $this->assertSame('unchanged', $this->import_label($course->id, $provider));
        $this->assertEquals($after, $DB->get_record('course', ['id' => $course->id], '*', MUST_EXIST));
        $this->assertEquals($otherbefore, $DB->get_record('course', ['id' => $other->id], '*', MUST_EXIST));
    }

    /**
     * Simulated provider outage and timeout preserve the last known value.
     */
    public function test_provider_failure_preserves_state(): void {
        global $DB;
        $this->resetAfterTest();
        $this->setAdminUser();
        $course = $this->getDataGenerator()->create_course(['summary' => 'Reviewed']);
        $before = $DB->get_record('course', ['id' => $course->id], '*', MUST_EXIST);
        foreach ([429, 503, 504] as $status) {
            $provider = static fn() => ['status' => $status, 'body' => '{"label":"Pending"}'];
            $this->assertSame('unavailable', $this->import_label($course->id, $provider));
            $this->assertEquals($before, $DB->get_record('course', ['id' => $course->id], '*', MUST_EXIST));
        }
        $timeout = static function (): array {
            throw new \RuntimeException('Synthetic timeout');
        };
        $this->assertSame('unavailable', $this->import_label($course->id, $timeout));
        $this->assertEquals($before, $DB->get_record('course', ['id' => $course->id], '*', MUST_EXIST));
        $recovered = static fn() => ['status' => 200, 'body' => '{"label":"Pending"}'];
        $this->assertSame('updated', $this->import_label($course->id, $recovered));
        $this->assertSame('Pending', $DB->get_field('course', 'summary', ['id' => $course->id]));
    }

    /**
     * Invalid responses must not modify any course record.
     */
    public function test_invalid_response_preserves_state(): void {
        global $DB;
        $this->resetAfterTest();
        $this->setAdminUser();
        $course = $this->getDataGenerator()->create_course(['summary' => 'Reviewed']);
        $before = $DB->get_records('course', [], 'id');
        $bodies = [
            '',
            '{',
            'null',
            '[]',
            '{"label":null}',
            '{"label":123}',
            '{"label":"Unexpected"}',
            '{"label":"Pending","extra":true}',
            str_repeat(' ', 4097),
            ['label' => 'Pending'],
        ];
        foreach ($bodies as $body) {
            $provider = static fn() => ['status' => 200, 'body' => $body];
            $this->assertSame('invalid', $this->import_label($course->id, $provider));
            $this->assertEquals($before, $DB->get_records('course', [], 'id'));
        }
    }
}
