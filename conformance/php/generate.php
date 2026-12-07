<?php

// Runs every case in ../cases through directorytree/ldaprecord v4.1.3 and
// directorytree/ldaprecord-laravel v4.0.6 and writes ../fixtures/<group>.json
// with a provenance header.

declare(strict_types=1);

// PHP's ext-ldap is the oracle for ldap_escape and ldap_explode_dn: never emulate it, or the
// fixtures would record the emulation instead of PHP. generate.sh installs it in the pinned image.
if (! extension_loaded('ldap')) {
    fwrite(STDERR, "ext-ldap is required; run `scripts/kit parity regenerate` (pinned image).\n");
    exit(1);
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

        // A local copy of BookStack\Access\LdapService::buildFilter's logic, using native ext-ldap
        // (BookStack's own classes are not loaded: they need a full BookStack application).
        // BookStack's Ldap::escape() calls ldap_escape($value, '', 0), which hex-escapes every byte.
        'bookstack_user_filter' => (static function () use ($case): array {
            $template = (string) $case['template'];
            $user = decodeInput($case);
            $escaped = ldap_escape($user, '', 0);
            $rendered = strtr($template, [
                '${user}' => $escaped,
                '{user}' => $escaped,
            ]);
            return ['filter' => $rendered];
        })(),

        // 'bookstack' mirrors BookStack\Access\LdapService::extractGroupNamesFromLdapGroupDns with
        // native ext-ldap (ldap_explode_dn($dn, 1)[0], array_unique); BookStack's class is not
        // loaded. 'ldaprecord' is the first RDN value per
        // LdapRecord's DistinguishedName::name(), de-duplicated in order.
        'bookstack_group_names' => (static function () use ($case): array {
            $bookstack = [];
            foreach ($case['group_dns'] as $groupDn) {
                $exploded = ldap_explode_dn($groupDn, 1);
                if ($exploded !== false && $exploded['count'] > 0) {
                    $bookstack[] = $exploded[0];
                }
            }
            $ldaprecord = [];
            foreach ($case['group_dns'] as $groupDn) {
                $dn = DistinguishedName::make($groupDn);
                if (! $dn->isEmpty()) {
                    $name = $dn->name();
                    if ($name !== null && ! in_array($name, $ldaprecord, true)) {
                        $ldaprecord[] = $name;
                    }
                }
            }
            return [
                'bookstack' => array_values(array_unique($bookstack)),
                'ldaprecord' => $ldaprecord,
            ];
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
