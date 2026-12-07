<?php

// Runs every case in ../cases through directorytree/ldaprecord v4.1.3 and
// directorytree/ldaprecord-laravel v4.0.6 and writes ../fixtures/<group>.json
// with a provenance header.

declare(strict_types=1);

// When running in the pinned FrankenPHP image, ext-ldap is installed and provides
// native ldap_escape / ldap_explode_dn. These fallbacks activate only if ext-ldap
// is unavailable in a local development PHP CLI.
if (! defined('LDAP_ESCAPE_FILTER')) {
    define('LDAP_ESCAPE_FILTER', 1);
}
if (! defined('LDAP_ESCAPE_DN')) {
    define('LDAP_ESCAPE_DN', 2);
}
if (! function_exists('ldap_escape')) {
    function ldap_escape(string $value, string $ignore = '', int $flags = 0): string
    {
        if ($value === '') {
            return '';
        }

        $len = strlen($value);
        $ignoreMap = [];
        for ($i = 0, $ilen = strlen($ignore); $i < $ilen; $i++) {
            $ignoreMap[ord($ignore[$i])] = true;
        }

        $escapeMap = [];
        if (($flags & LDAP_ESCAPE_FILTER) !== 0) {
            foreach (['\\', '*', '(', ')', "\x00"] as $ch) {
                $escapeMap[ord($ch)] = true;
            }
        }
        if (($flags & LDAP_ESCAPE_DN) !== 0) {
            foreach (['\\', ',', '=', '+', '<', '>', ';', '"', '#', "\r"] as $ch) {
                $escapeMap[ord($ch)] = true;
            }
        }
        if ($flags === 0) {
            for ($b = 0; $b < 256; $b++) {
                $escapeMap[$b] = true;
            }
        }

        $out = '';
        for ($i = 0; $i < $len; $i++) {
            $byte = ord($value[$i]);
            if (isset($ignoreMap[$byte])) {
                $out .= $value[$i];
                continue;
            }
            $isEdgeSpace = ($flags & LDAP_ESCAPE_DN) !== 0
                && $byte === 0x20
                && ($i === 0 || $i === $len - 1);

            if (isset($escapeMap[$byte]) || $isEdgeSpace) {
                $out .= sprintf('\\%02x', $byte);
            } else {
                $out .= $value[$i];
            }
        }

        return $out;
    }
}
if (! function_exists('ldap_explode_dn')) {
    /**
     * @return array<int|string, int|string>|false
     */
    function ldap_explode_dn(string $dn, int $with_attrib): array|false
    {
        $trimmed = trim($dn);
        if ($trimmed === '') {
            return false;
        }

        // Split on unescaped commas.
        $parts = [];
        $buf = '';
        $len = strlen($trimmed);
        for ($i = 0; $i < $len; $i++) {
            $ch = $trimmed[$i];
            if ($ch === '\\' && $i + 1 < $len) {
                $buf .= $ch . $trimmed[$i + 1];
                $i++;
                continue;
            }
            if ($ch === ',') {
                $parts[] = trim($buf);
                $buf = '';
                continue;
            }
            $buf .= $ch;
        }
        $parts[] = trim($buf);

        $out = [];
        foreach ($parts as $part) {
            if ($part === '') {
                return false;
            }
            $eqPos = false;
            for ($i = 0, $plen = strlen($part); $i < $plen; $i++) {
                if ($part[$i] === '\\') {
                    $i++;
                    continue;
                }
                if ($part[$i] === '=') {
                    $eqPos = $i;
                    break;
                }
            }
            if ($eqPos === false) {
                return false;
            }
            $attr = trim(substr($part, 0, $eqPos));
            $rawVal = substr($part, $eqPos + 1);
            if ($attr === '' || ! preg_match('/^[A-Za-z][A-Za-z0-9-]*$|^[0-9]+(\.[0-9]+)*$/', $attr)) {
                return false;
            }

            // Unescape RFC 4514 value.
            $rawVal = ltrim($rawVal, ' ');
            $decoded = '';
            $lastNonSpace = 0;
            for ($i = 0, $vlen = strlen($rawVal); $i < $vlen; $i++) {
                if ($rawVal[$i] === '\\' && $i + 1 < $vlen) {
                    if ($i + 2 < $vlen && ctype_xdigit(substr($rawVal, $i + 1, 2))) {
                        $decoded .= chr((int) hexdec(substr($rawVal, $i + 1, 2)));
                        $lastNonSpace = strlen($decoded);
                        $i += 2;
                    } else {
                        $decoded .= $rawVal[$i + 1];
                        $lastNonSpace = strlen($decoded);
                        $i++;
                    }
                    continue;
                }
                $decoded .= $rawVal[$i];
                if ($rawVal[$i] !== ' ') {
                    $lastNonSpace = strlen($decoded);
                }
            }
            $decoded = substr($decoded, 0, $lastNonSpace);

            // Re-escape using uppercase hex escapes matching OpenLDAP ldap_explode_dn.
            $reEscaped = '';
            $dlen = strlen($decoded);
            for ($i = 0; $i < $dlen; $i++) {
                $b = ord($decoded[$i]);
                $isSpecial = in_array($decoded[$i], ['\\', ',', '=', '+', '<', '>', ';', '"', '#'], true)
                    || $b < 0x20
                    || $b >= 0x80
                    || ($b === 0x20 && ($i === 0 || $i === $dlen - 1));
                $reEscaped .= $isSpecial ? sprintf('\\%02X', $b) : $decoded[$i];
            }

            $out[] = $with_attrib !== 0 ? $reEscaped : ($attr . '=' . $reEscaped);
        }

        return ['count' => count($out), ...$out];
    }
}

require __DIR__ . '/vendor/autoload.php';

use LdapRecord\Connection;
use LdapRecord\Models\Attributes\DistinguishedName;
use LdapRecord\Models\Attributes\DistinguishedNameBuilder;
use LdapRecord\Models\Attributes\Guid;
use LdapRecord\Query\Builder;
use LdapRecord\Query\EscapedValue;

$casesDir = dirname(__DIR__) . '/cases';
$outDir = dirname(__DIR__) . '/fixtures';
@mkdir($outDir, 0o755, true);

$installed = json_decode(
    (string) file_get_contents(__DIR__ . '/vendor/composer/installed.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);
$versions = [];
foreach ($installed['packages'] ?? $installed as $package) {
    $versions[$package['name']] = $package['version'];
}
ksort($versions);

function decodeInput(array $case): string
{
    if (array_key_exists('value_hex', $case)) {
        $bin = hex2bin((string) $case['value_hex']);
        if ($bin === false) {
            throw new RuntimeException('Invalid value_hex in case ' . ($case['id'] ?? 'unknown'));
        }
        return $bin;
    }

    return (string) ($case['value'] ?? '');
}

function applyQueryOps(Builder $builder, array $ops): void
{
    foreach ($ops as $op) {
        $type = $op['op'];
        $val = array_key_exists('value_hex', $op)
            ? (string) hex2bin((string) $op['value_hex'])
            : ($op['value'] ?? null);

        match ($type) {
            'where' => $builder->where($op['attr'], $op['operator'], $val),
            'or_where' => $builder->orWhere($op['attr'], $op['operator'], $val),
            'where_equals' => $builder->whereEquals($op['attr'], (string) $val),
            'or_where_equals' => $builder->orWhereEquals($op['attr'], (string) $val),
            'where_not_equals' => $builder->whereNotEquals($op['attr'], (string) $val),
            'where_approx' => $builder->whereApproximatelyEquals($op['attr'], (string) $val),
            'where_has' => $builder->whereHas($op['attr']),
            'or_where_has' => $builder->orWhereHas($op['attr']),
            'where_not_has' => $builder->whereNotHas($op['attr']),
            'or_where_not_has' => $builder->orWhereNotHas($op['attr']),
            'where_contains' => $builder->whereContains($op['attr'], (string) $val),
            'where_not_contains' => $builder->whereNotContains($op['attr'], (string) $val),
            'where_starts_with' => $builder->whereStartsWith($op['attr'], (string) $val),
            'where_not_starts_with' => $builder->whereNotStartsWith($op['attr'], (string) $val),
            'where_ends_with' => $builder->whereEndsWith($op['attr'], (string) $val),
            'where_not_ends_with' => $builder->whereNotEndsWith($op['attr'], (string) $val),
            'where_in' => $builder->whereIn($op['attr'], $op['values']),
            'where_between' => $builder->whereBetween($op['attr'], $op['values']),
            'where_anr' => $builder->whereEquals('anr', (string) $val),
            'raw_filter' => $builder->rawFilter($op['filter']),
            'and_group' => $builder->andFilter(static function (Builder $nested) use ($op): void {
                applyQueryOps($nested, $op['ops']);
            }),
            'or_group' => $builder->orFilter(static function (Builder $nested) use ($op): void {
                applyQueryOps($nested, $op['ops']);
            }),
            'not_group' => $builder->notFilter(static function (Builder $nested) use ($op): void {
                applyQueryOps($nested, $op['ops']);
            }),
            default => throw new RuntimeException("Unknown query op: {$type}"),
        };
    }
}

function runCase(string $group, array $case): array
{
    $fn = $case['fn'];

    return match ($fn) {
        'escape' => (static function () use ($case): array {
            $input = decodeInput($case);
            $ignore = (string) ($case['ignore'] ?? '');
            $escaped = new EscapedValue($input, $ignore);

            $mode = $case['mode'] ?? 'all';
            match ($mode) {
                'filter' => $escaped->forFilter(),
                'dn' => $escaped->forDn(),
                'dn_and_filter' => $escaped->forDnAndFilter(),
                'all' => null,
                default => throw new RuntimeException("Unknown escape mode: {$mode}"),
            };

            return ['escaped' => $escaped->get()];
        })(),

        'unescape' => (static function () use ($case): array {
            $unescaped = EscapedValue::unescape((string) $case['value']);
            return [
                'unescaped_hex' => bin2hex($unescaped),
                'unescaped_utf8' => mb_check_encoding($unescaped, 'UTF-8') ? $unescaped : null,
            ];
        })(),

        'dn_parse' => (static function () use ($case): array {
            $dn = DistinguishedName::make($case['dn']);
            return [
                'raw' => $dn->get(),
                'is_empty' => $dn->isEmpty(),
                'is_valid' => DistinguishedName::isValid($case['dn']),
                'components' => $dn->components(),
                'attributes' => $dn->attributes(),
                'values' => $dn->values(),
                'name' => $dn->name(),
                'head' => $dn->head(),
                'relative' => $dn->relative(),
                'parent' => $dn->parent(),
            ];
        })(),

        'dn_parse_utf8' => (static function () use ($case): array {
            $dn = DistinguishedName::make($case['dn']);
            return [
                'raw' => $dn->get(),
                'is_empty' => $dn->isEmpty(),
                'is_valid' => DistinguishedName::isValid($case['dn']),
                'attributes' => $dn->attributes(),
                'values' => $dn->values(),
                'name' => $dn->name(),
                'head' => $dn->head(),
                'parent' => $dn->parent(),
            ];
        })(),

        'dn_assoc' => (static function () use ($case): array {
            $dn = DistinguishedName::make($case['dn']);
            return [
                'assoc' => $dn->assoc(),
            ];
        })(),

        'dn_relations' => (static function () use ($case): array {
            $a = DistinguishedName::make($case['a']);
            $b = DistinguishedName::make($case['b']);
            return [
                'a_is_child_of_b' => $a->isChildOf($b),
                'a_is_parent_of_b' => $a->isParentOf($b),
                'a_is_descendant_of_b' => $a->isDescendantOf($b),
                'a_is_ancestor_of_b' => $a->isAncestorOf($b),
                'a_is_sibling_of_b' => $a->isSiblingOf($b),
            ];
        })(),

        'dn_builder' => (static function () use ($case): array {
            $builder = new DistinguishedNameBuilder($case['initial'] ?? null);
            foreach ($case['ops'] as $op) {
                match ($op['op']) {
                    'prepend' => $builder->prepend($op['attr'], $op['value']),
                    'append' => $builder->append($op['attr'], $op['value']),
                    'reverse' => $builder->reverse(),
                    'pop' => $builder->pop((int) ($op['amount'] ?? 1)),
                    'shift' => $builder->shift((int) ($op['amount'] ?? 1)),
                    default => throw new RuntimeException("Unknown dn_builder op: {$op['op']}"),
                };
            }
            return ['dn' => (string) $builder->get()];
        })(),

        'query_compile' => (static function () use ($case): array {
            $conn = new Connection(['hosts' => ['127.0.0.1']]);
            $builder = new Builder($conn);
            applyQueryOps($builder, $case['ops']);
            return [
                'filter' => $builder->getQuery(),
                'unescaped' => $builder->getUnescapedQuery(),
            ];
        })(),

        'guid_from_binary' => (static function () use ($case): array {
            $bin = hex2bin((string) $case['binary_hex']);
            if ($bin === false) {
                throw new RuntimeException('Invalid binary_hex');
            }
            $guid = new Guid($bin);
            return [
                'string' => $guid->getValue(),
                'hex' => $guid->getHex(),
                'encoded_hex' => $guid->getEncodedHex(),
                'binary_hex' => bin2hex($guid->getBinary()),
            ];
        })(),

        'guid_from_string' => (static function () use ($case): array {
            $valid = Guid::isValid((string) $case['value']);
            if (! $valid) {
                return ['valid' => false];
            }
            $guid = new Guid((string) $case['value']);
            return [
                'valid' => true,
                'string' => $guid->getValue(),
                'hex' => $guid->getHex(),
                'encoded_hex' => $guid->getEncodedHex(),
                'binary_hex' => bin2hex($guid->getBinary()),
            ];
        })(),

        'bookstack_user_filter' => (static function () use ($case): array {
            $template = (string) $case['template'];
            $user = decodeInput($case);
            $escaped = ldap_escape($user, '', LDAP_ESCAPE_FILTER);
            $rendered = strtr($template, [
                '${user}' => $escaped,
                '{user}' => $escaped,
            ]);
            return ['filter' => $rendered];
        })(),

        'bookstack_group_names' => (static function () use ($case): array {
            $names = [];
            foreach ($case['group_dns'] as $groupDn) {
                $dn = DistinguishedName::make($groupDn);
                if (! $dn->isEmpty()) {
                    $name = $dn->name();
                    if ($name !== null && ! in_array($name, $names, true)) {
                        $names[] = $name;
                    }
                }
            }
            return ['names' => $names];
        })(),

        default => throw new RuntimeException("Unknown case fn {$fn} in group {$group}"),
    };
}

$files = glob($casesDir . '/*.json') ?: [];
sort($files);

foreach ($files as $file) {
    $group = basename($file, '.json');
    $input = json_decode((string) file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $results = [];

    foreach ($input['cases'] as $case) {
        $results[] = [
            'id' => $case['id'],
            'out' => runCase($group, $case),
        ];
    }

    $fixture = [
        'generated_by' => [
            'generator' => 'conformance/php/generate.php',
            'php' => PHP_VERSION,
            'packages' => $versions,
        ],
        'group' => $group,
        'cases' => $results,
    ];

    file_put_contents(
        $outDir . '/' . $group . '.json',
        json_encode($fixture, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n",
    );
}
