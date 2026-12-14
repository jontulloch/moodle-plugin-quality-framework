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
 * Integration privacy and diagnostic regression tests.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace local_qualitytest;

use PHPUnit\Framework\Attributes\CoversNothing;

/**
 * Exercise minimal synthetic requests and bounded diagnostic outcomes.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversNothing]
final class integration_privacy_test extends \advanced_testcase {
    /**
     * Example integration adapter with a fixed request and diagnostic contract.
     *
     * No transport, logging backend or actual credentials are involved.
     *
     * @param array $record Synthetic local record.
     * @param string $credential Synthetic configuration value.
     * @param callable $provider Simulated provider.
     * @return array Minimal diagnostic outcome.
     */
    private function request_review(array $record, string $credential, callable $provider): array {
        if ($credential === '') {
            return ['status' => 'configuration_required'];
        }
        $request = ['reference' => $record['reference'], 'operation' => 'review'];
        try {
            $response = $provider($request, $credential);
        } catch (\RuntimeException $e) {
            return ['status' => 'unavailable'];
        }
        if (!is_array($response) || !isset($response['status']) || !is_int($response['status'])) {
            return ['status' => 'invalid_response'];
        }
        if ($response['status'] !== 200) {
            return ['status' => 'unavailable'];
        }
        if (($response['result'] ?? null) !== 'accepted') {
            return ['status' => 'invalid_response'];
        }
        return ['status' => 'accepted'];
    }

    /**
     * Example synthetic local data containing fields not needed by the provider.
     *
     * @return array Synthetic record.
     */
    private function record(): array {
        return [
            'reference' => 'SYNTHETIC-001',
            'name' => 'Synthetic Name',
            'email' => 'synthetic@example.invalid',
            'notes' => 'Synthetic private note',
            'grade' => 71,
        ];
    }

    /**
     * Only the declared fields are passed to the simulated service.
     */
    public function test_minimal_request(): void {
        $record = $this->record();
        $credential = 'SYNTHETIC-CONFIGURATION-VALUE';
        $calls = 0;
        $provider = function (array $request, string $configuration) use (&$calls, $credential): array {
            $calls++;
            $this->assertSame(['reference' => 'SYNTHETIC-001', 'operation' => 'review'], $request);
            $this->assertSame($credential, $configuration);
            return ['status' => 200, 'result' => 'accepted', 'internal' => 'Synthetic provider detail'];
        };
        $this->assertSame(['status' => 'accepted'], $this->request_review($record, $credential, $provider));
        $this->assertSame(1, $calls);
    }

    /**
     * Missing configuration prevents any service call.
     */
    public function test_missing_configuration(): void {
        $calls = 0;
        $provider = static function (array $request, string $configuration) use (&$calls): array {
            $calls++;
            return ['status' => 200, 'result' => 'accepted'];
        };
        $this->assertSame(['status' => 'configuration_required'], $this->request_review($this->record(), '', $provider));
        $this->assertSame(0, $calls);
    }

    /**
     * Diagnostics use fixed outcomes rather than reflecting provider details.
     */
    public function test_bounded_diagnostics(): void {
        $record = $this->record();
        $credential = 'SYNTHETIC-CONFIGURATION-VALUE';
        $detail = $credential . ' ' . $record['notes'];
        $cases = [
            [['status' => 503, 'message' => $detail], 'unavailable'],
            [['status' => 200, 'result' => $detail], 'invalid_response'],
            [['status' => $detail], 'invalid_response'],
            [null, 'invalid_response'],
        ];
        foreach ($cases as [$response, $expected]) {
            $provider = static fn(array $request, string $configuration) => $response;
            $this->assertSame(['status' => $expected], $this->request_review($record, $credential, $provider));
        }
        $failure = static function (array $request, string $configuration) use ($detail): array {
            throw new \RuntimeException($detail);
        };
        $this->assertSame(['status' => 'unavailable'], $this->request_review($record, $credential, $failure));
        $recovered = static fn(array $request, string $configuration) => ['status' => 200, 'result' => 'accepted'];
        $this->assertSame(['status' => 'accepted'], $this->request_review($record, $credential, $recovered));
    }

    /**
     * Example administrative configuration inspection with a minimal response.
     *
     * @return array Configuration presence only.
     */
    private function configuration_status(): array {
        require_capability('moodle/site:config', \context_system::instance());
        return ['configured' => (string) get_config('local_qualitytest', 'syntheticconfiguration') !== ''];
    }

    /**
     * Stored configuration status requires administrative permission.
     */
    public function test_stored_configuration_access(): void {
        $this->resetAfterTest();
        $this->setAdminUser();
        $value = 'SYNTHETIC-CONFIGURATION-VALUE';
        set_config('syntheticconfiguration', $value, 'local_qualitytest');
        $this->assertSame(['configured' => true], $this->configuration_status());
        $generator = $this->getDataGenerator();
        $course = $generator->create_course();
        $teacher = $generator->create_user();
        $student = $generator->create_user();
        $generator->enrol_user($teacher->id, $course->id, 'editingteacher');
        $generator->enrol_user($student->id, $course->id, 'student');
        foreach ([$teacher, $student] as $actor) {
            $this->setUser($actor);
            $denied = false;
            try {
                $this->configuration_status();
            } catch (\required_capability_exception $e) {
                $denied = true;
            }
            $this->assertTrue($denied);
        }
        $this->setAdminUser();
        $this->assertSame($value, get_config('local_qualitytest', 'syntheticconfiguration'));
        unset_config('syntheticconfiguration', 'local_qualitytest');
        $this->assertSame(['configured' => false], $this->configuration_status());
    }

    /**
     * Record only bounded diagnostic outcomes in a disposable local log.
     */
    public function test_diagnostic_log_contents(): void {
        $this->resetAfterTest();
        $record = $this->record();
        $credential = 'SYNTHETIC-CONFIGURATION-VALUE';
        $detail = $credential . ' ' . $record['notes'];
        $directory = make_request_directory();
        $path = $directory . '/integration-diagnostics.jsonl';
        $providers = [
            static fn() => ['status' => 503, 'message' => $detail],
            static fn() => ['status' => 200, 'result' => $detail],
            static function () use ($detail): array {
                throw new \RuntimeException($detail);
            },
            static fn() => ['status' => 200, 'result' => 'accepted'],
        ];
        foreach ($providers as $provider) {
            $diagnostic = $this->request_review($record, $credential, $provider);
            $line = json_encode($diagnostic, JSON_THROW_ON_ERROR) . "\n";
            $this->assertSame(strlen($line), file_put_contents($path, $line, FILE_APPEND | LOCK_EX));
        }
        $this->assertSame(
            "{\"status\":\"unavailable\"}\n{\"status\":\"invalid_response\"}\n" .
                "{\"status\":\"unavailable\"}\n{\"status\":\"accepted\"}\n",
            file_get_contents($path)
        );
        $this->assertStringNotContainsString($credential, file_get_contents($path));
        $this->assertStringNotContainsString($record['notes'], file_get_contents($path));
        $this->assertStringNotContainsString($record['email'], file_get_contents($path));
        $this->assertTrue(unlink($path));
    }

    /**
     * Simulated review failure leaves an existing native Assignment grade intact.
     */
    public function test_academic_state_preservation(): void {
        global $CFG, $DB;
        require_once($CFG->dirroot . '/mod/assign/locallib.php');
        $this->resetAfterTest();
        $this->setAdminUser();
        $generator = $this->getDataGenerator();
        $course = $generator->create_course();
        $student = $generator->create_user();
        $generator->enrol_user($student->id, $course->id, 'student');
        $activity = $generator->create_module('assign', ['course' => $course->id, 'grade' => 100]);
        $assign = new \assign(\context_module::instance($activity->cmid), null, null);
        $assign->get_user_submission($student->id, true, 0);
        $grade = $assign->get_user_grade($student->id, true, 0);
        // Trusted fixture setup, not a user-facing grading operation.
        $DB->set_field('assign_grades', 'grade', 71, ['id' => $grade->id]);
        $before = $DB->get_records('assign_grades', ['assignment' => $activity->id], 'id');
        $submissions = $DB->get_records('assign_submission', ['assignment' => $activity->id], 'id');
        $record = $this->record();
        $credential = 'SYNTHETIC-CONFIGURATION-VALUE';
        $provider = static fn() => ['status' => 503, 'message' => 'Synthetic service failure'];
        $this->assertSame(['status' => 'unavailable'], $this->request_review($record, $credential, $provider));
        $this->assertEquals($before, $DB->get_records('assign_grades', ['assignment' => $activity->id], 'id'));
        $this->assertEquals($submissions, $DB->get_records('assign_submission', ['assignment' => $activity->id], 'id'));
        $this->assertEquals(71, $DB->get_field('assign_grades', 'grade', ['id' => $grade->id]));
    }
}
