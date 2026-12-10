<?php
// Shared lexical filtering; inspected source is never executed.
function quality_source_tokens(string $source): array {
    return array_values(array_filter(token_get_all($source), static fn($t) =>
        !is_array($t) || !in_array($t[0], [T_WHITESPACE,T_COMMENT,T_DOC_COMMENT],true)));
}
