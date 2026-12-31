// Retain counts only; never retain raw browser console text or arguments.
function classify(type, text) {
    if (!['error', 'warning'].includes(type) || typeof text !== 'string' || !text.startsWith('Deprecation: ')) {
        return {deprecations: 0, knownCheckbox: 0};
    }
    const knownCheckbox = text.includes('updateSlavesFromMasterState') &&
        text.includes('updateTargetsFromTogglerState') && text.includes('MDL-79756');
    return {deprecations: 1, knownCheckbox: Number(knownCheckbox)};
}

function monitor(page) {
    const counts = {deprecations: 0, knownCheckbox: 0};
    const listener = message => {
        const delta = classify(message.type(), message.text());
        counts.deprecations += delta.deprecations;
        counts.knownCheckbox += delta.knownCheckbox;
    };
    page.on('console', listener);
    return () => {
        page.off('console', listener);
        return {...counts};
    };
}

module.exports = {classify, monitor};
