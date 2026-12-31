const {test} = require('node:test');
const assert = require('node:assert/strict');
const {EventEmitter} = require('node:events');
const {classify, monitor} = require('./runtime-deprecation.cjs');
const known = 'Deprecation: updateSlavesFromMasterState. Use updateTargetsFromTogglerState. MDL-79756';

test('recognizes Moodle console errors and warnings', () => {
    assert.deepEqual(classify('error', known), {deprecations: 1, knownCheckbox: 1});
    assert.deepEqual(classify('warning', 'Deprecation: other API'), {deprecations: 1, knownCheckbox: 0});
});
test('ignores unrelated text and levels', () => {
    for (const [type,text] of [['log', known], ['error', 'not a deprecation'], ['warning', 'example ' + known]]) {
        assert.deepEqual(classify(type, text), {deprecations: 0, knownCheckbox: 0});
    }
});
test('monitor counts without retaining messages and detaches', () => {
    const page = new EventEmitter();
    const stop = monitor(page);
    page.emit('console', {type: () => 'error', text: () => known});
    page.emit('console', {type: () => 'warning', text: () => 'Deprecation: private detail'});
    assert.deepEqual(stop(), {deprecations: 2, knownCheckbox: 1});
    assert.equal(page.listenerCount('console'), 0);
});
