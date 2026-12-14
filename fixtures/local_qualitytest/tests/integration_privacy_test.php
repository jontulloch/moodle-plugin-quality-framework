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
}
