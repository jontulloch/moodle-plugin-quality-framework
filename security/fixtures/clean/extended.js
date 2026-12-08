// Static controls only. Never execute.
function safeBrowserVariant(node) {
    const value = localStorage.getItem('synthetic');
    node.textContent = value;
    return JSON.parse('{"ok":true}');
}
