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
 * Synthetic CSV batch import regression tests.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace local_qualitytest;

use PHPUnit\Framework\Attributes\CoversNothing;

/**
 * Validate bounded CSV imports and atomic updates using disposable records.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversNothing]
final class integration_batch_test extends \advanced_testcase {
    /**
     * Parse a deliberately narrow two-column CSV contract before any writes.
     *
     * @param string $csv Synthetic CSV data.
     * @param array $targets Trusted local mapping of external keys to course IDs.
     * @return array Validated updates indexed by local course ID.
     */
    private function parse_batch(string $csv, array $targets): array {
        if (strlen($csv) > 4096) {
            throw new \InvalidArgumentException('CSV exceeds fixture size limit');
        }
        $lines = preg_split('/\r\n|\n|\r/', rtrim($csv, "\r\n"));
        if (count($lines) < 2 || count($lines) > 21 || array_shift($lines) !== 'reference,label') {
            throw new \InvalidArgumentException('Invalid CSV header or row count');
        }
        $updates = [];
        foreach ($lines as $line) {
            // This fixture accepts only unquoted tokens, not arbitrary spreadsheet text.
            if (!preg_match('/\A[A-Z][0-9]+,(Pending|Reviewed)\z/', $line)) {
                throw new \InvalidArgumentException('Invalid CSV row');
            }
            [$reference, $label] = explode(',', $line);
            if (!isset($targets[$reference]) || isset($updates[$targets[$reference]])) {
                throw new \InvalidArgumentException('Unknown or repeated target');
            }
            $updates[$targets[$reference]] = $label;
        }
        return $updates;
    }

    /**
     * Apply a validated batch atomically with a simulated processing callback.
     *
     * @param string $csv Synthetic CSV data.
     * @param array $targets Trusted local mapping.
     * @param callable $afterwrite Test callback after each changed record.
     * @return int Number of changed records.
     */
    private function import_batch(string $csv, array $targets, callable $afterwrite): int {
        global $DB;
        $updates = $this->parse_batch($csv, $targets);
        $transaction = $DB->start_delegated_transaction();
        $changed = 0;
        try {
            foreach ($updates as $id => $label) {
                $current = $DB->get_field('course', 'summary', ['id' => $id], MUST_EXIST);
                if ($current === $label) {
                    continue;
                }
                $DB->set_field('course', 'summary', $label, ['id' => $id]);
                $afterwrite(++$changed);
            }
            $transaction->allow_commit();
        } catch (\Exception $e) {
            $transaction->rollback($e);
        }
        return $changed;
    }

    /**
     * Import valid rows, repeat safely and leave unrelated records unchanged.
     */
    public function test_valid_batch_and_repeat(): void {
        global $DB;
        $this->resetAfterTest();
        $this->setAdminUser();
        $generator = $this->getDataGenerator();
        $first = $generator->create_course(['summary' => 'Pending']);
        $second = $generator->create_course(['summary' => 'Pending']);
        $other = $generator->create_course(['summary' => 'Independent']);
        $otherbefore = $DB->get_record('course', ['id' => $other->id], '*', MUST_EXIST);
        $targets = ['A1' => $first->id, 'A2' => $second->id];
        $csv = "reference,label\r\nA1,Reviewed\r\nA2,Reviewed\r\n";
        $noop = static function (int $count): void {
            // No external side effects.
        };
        $this->assertSame(2, $this->import_batch($csv, $targets, $noop));
        foreach ($targets as $id) {
            $this->assertSame('Reviewed', $DB->get_field('course', 'summary', ['id' => $id]));
        }
        $after = $DB->get_records('course', [], 'id');
        $this->assertSame(0, $this->import_batch($csv, $targets, $noop));
        $this->assertEquals($after, $DB->get_records('course', [], 'id'));
        $this->assertEquals($otherbefore, $DB->get_record('course', ['id' => $other->id], '*', MUST_EXIST));
    }

    /**
     * Invalid later rows must prevent even the first valid row from being written.
     */
    public function test_invalid_batch_preserves_records(): void {
        global $DB;
        $this->resetAfterTest();
        $this->setAdminUser();
        $course = $this->getDataGenerator()->create_course(['summary' => 'Pending']);
        $targets = ['A1' => $course->id];
        $before = $DB->get_records('course', [], 'id');
        $prefix = "reference,label\nA1,Reviewed\n";
        $invalid = [
            "wrong,label\nA1,Reviewed",
            'reference,label',
            $prefix . 'A1,Pending',
            $prefix . 'A2,Reviewed',
            $prefix . 'A1',
            $prefix . 'A1,Reviewed,extra',
            $prefix . 'A1,Unknown',
            $prefix . str_repeat(' ', 4097),
        ];
        $writes = 0;
        $callback = static function (int $count) use (&$writes): void {
            $writes = $count;
        };
        foreach ($invalid as $csv) {
            $rejected = false;
            try {
                $this->import_batch($csv, $targets, $callback);
            } catch (\InvalidArgumentException $e) {
                $rejected = true;
            }
            $this->assertTrue($rejected);
            $this->assertSame(0, $writes);
            $this->assertEquals($before, $DB->get_records('course', [], 'id'));
        }
    }

    /**
     * A processing exception after a write rolls back the entire batch.
     */
    public function test_batch_rollback(): void {
        global $DB;
        $this->resetAfterTest();
        // Moodle PHPUnit normally wraps tests in a transaction. A real rollback
        // requires disabling that wrapper before creating fixture records.
        $this->preventResetByRollback();
        $this->setAdminUser();
        $generator = $this->getDataGenerator();
        $first = $generator->create_course(['summary' => 'Pending']);
        $second = $generator->create_course(['summary' => 'Pending']);
        $before = $DB->get_records('course', [], 'id');
        $targets = ['A1' => $first->id, 'A2' => $second->id];
        $csv = "reference,label\nA1,Reviewed\nA2,Reviewed";
        $observed = false;
        $failure = function (int $count) use ($first, &$observed): void {
            global $DB;
            $this->assertSame(1, $count);
            $observed = $DB->get_field('course', 'summary', ['id' => $first->id]) === 'Reviewed';
            throw new \RuntimeException('Synthetic processing failure');
        };
        $rejected = false;
        try {
            $this->import_batch($csv, $targets, $failure);
        } catch (\RuntimeException $e) {
            $this->assertSame('Synthetic processing failure', $e->getMessage());
            $rejected = true;
        }
        $this->assertTrue($observed);
        $this->assertTrue($rejected);
        $this->assertEquals($before, $DB->get_records('course', [], 'id'));
        $this->assertFalse($DB->is_transaction_started());
    }
}
