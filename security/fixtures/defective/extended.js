// Deliberate static defects. Never execute.
function probeEvalVariant(value) {
    const other = value;
    eval(other);
}
function probeHtmlVariant(node, value) {
    node.innerHTML = String(value);
}
function probeBrowserVariant(node) {
    const input = localStorage.getItem('synthetic');
    const value = input.trim();
    node.insertAdjacentHTML('beforeend', value);
}
