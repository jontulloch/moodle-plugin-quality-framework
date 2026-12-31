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
 * Runtime Moodle deprecation controls, installed only in the disposable CI test environment.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace local_qualitytest;

use PHPUnit\Framework\Attributes\CoversNothing;

/**
 * Verify Moodle's own debugging capture against a real deprecated API.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversNothing]
final class runtime_deprecation_test extends \advanced_testcase {
    /**
     * Positive control: a real deprecated API emits its documented notice.
     */
    public function test_deprecated_api_control(): void {
        $this->resetAfterTest();
        $subsystems = \get_core_subsystems(true);
        $messages = $this->getDebuggingMessages();
        $this->assertCount(1, $messages);
        $this->assertStringContainsString('get_core_subsystems', $messages[0]->message);
        $this->assertStringContainsString('has been deprecated', $messages[0]->message);
        $this->assertStringContainsString('MDL-82287', $messages[0]->message);
        $this->assertDebuggingCalled(null, DEBUG_DEVELOPER);
        $this->assertSame(\core_component::get_core_subsystems(), $subsystems);
        $this->assertDebuggingNotCalled();
    }

    /**
     * Negative control: the supported API does not emit a debugging notice.
     */
    public function test_supported_api_control(): void {
        $this->resetAfterTest();
        $this->assertNotEmpty(\core_component::get_core_subsystems());
        $this->assertDebuggingNotCalled();
    }

    /**
     * Normal test: the synthetic plugin privacy declaration and its language string.
     */
    public function test_normal_privacy_declaration(): void {
        $this->resetAfterTest();
        $reason = \local_qualitytest\privacy\provider::get_reason();
        $this->assertSame('privacy:metadata', $reason);
        $this->assertTrue(get_string_manager()->string_exists($reason, 'local_qualitytest'));
        $this->assertNotEmpty(get_string($reason, 'local_qualitytest'));
        $this->assertDebuggingNotCalled();
    }
}
