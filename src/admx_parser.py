# (C) 2026 Noverse (nohuto). All Rights Reserved.
# https://github.com/nohuto
# https://discord.gg/E2ybG4j9jU

from __future__ import annotations

import argparse
import io
import json
import logging
import os
import re
import sys
from collections import Counter
from itertools import combinations
from pathlib import Path
from typing import Any, Iterable, Match, Sequence
from xml.etree import ElementTree as et

try:
    import yaml
except ImportError:
    yaml = None

LOG = logging.getLogger('admx_parser')
STRING_TOKEN = re.compile(r'\$\((?:string|String)\.(?P<id>[^)]+)\)')

# since no ADMX defines that, we've to get it like that
OBSOLETE_POLICY = re.compile(
    r'^\s*(?:note:\s*)?'
    r'this (?:policy(?: setting)?|setting) (?:is|has been) '
    r'(?:deprecated|obsolete|unsupported)\b'
    r'|\A\s*(?:deprecated|obsolete|unsupported)\.?\s*\Z',
    re.IGNORECASE | re.MULTILINE,
)
SMART_DOUBLE_QUOTES = str.maketrans(
    {
        '\u201c': '"',
        '\u201d': '"',
        '\u201e': '"',
        '\u201f': '"',
    }
)
ELEMENT_ATTRIBUTES = {
    'required': 'Required',
    'maxLength': 'MaxLength',
    'maxStrings': 'MaxStrings',
    'expandable': 'Expandable',
    'storeAsText': 'StoreAsText',
    'additive': 'Additive',
    'explicitValue': 'ExplicitValue',
    'valuePrefix': 'ValuePrefix',
    'soft': 'Soft',
    'clientExtension': 'ClientExtension',
}
BOOL_ATTRIBUTES = {
    'required',
    'expandable',
    'storeAsText',
    'additive',
    'explicitValue',
    'soft',
}


def _load_xml(path: Path) -> et.Element:
    try:
        root = et.parse(path).getroot()
    except LookupError:
        # UTF-16 templates can declare the invalid encoding "unicode"
        root = et.parse(path, et.XMLParser(encoding='utf-16')).getroot()
    for node in root.iter():
        node.tag = node.tag.rpartition('}')[2]
    return root


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='Parse Windows ADMX/ADML policy definitions into structured data',
    )
    parser.add_argument(
        '-d',
        '--definitions',
        type=Path,
        default=Path(r'C:\Windows\PolicyDefinitions'),
        help='Path to the PolicyDefinitions directory. Defaults to C:\\Windows\\PolicyDefinitions',
    )
    parser.add_argument(
        '-l',
        '--language',
        dest='languages',
        action='append',
        help='Language folder to include (can be added multiple times). Defaults to auto discovery',
    )
    parser.add_argument(
        '-i',
        '--ignore',
        dest='ignored_admx',
        action='append',
        help='ADMX base name to ignore (with or without the .admx extension)',
    )
    parser.add_argument(
        '--class',
        dest='class_filter',
        choices=('Machine', 'User', 'Both'),
        action='append',
        help='Match an exact policy class. Can be specified multiple times',
    )
    parser.add_argument(
        '--category',
        dest='category_filter',
        help='Filter by internal category name (case insensitive substring)',
    )
    parser.add_argument(
        '--policy',
        dest='policy_filter',
        help='Filter policies whose internal or display name contains this string (case insensitive)',
    )
    parser.add_argument(
        '--include-obsolete',
        action='store_true',
        help='Include policies marked as deprecated/obsolete/unsupported',
    )
    parser.add_argument(
        '--format',
        choices=('json', 'yaml'),
        default='json',
        help='Output format for the policy file',
    )
    parser.add_argument(
        '--output',
        type=Path,
        help='Optional path to save the serialized payload',
    )
    parser.add_argument(
        '--categories-output',
        type=Path,
        help='Optional path to save category metadata JSON',
    )
    parser.add_argument(
        '--supported-output',
        type=Path,
        help='Optional path to save the meanings of all Supported IDs (ignores filters)',
    )
    parser.add_argument(
        '--compress',
        action='store_true',
        help='Minified JSON output (ignored when --format yaml)',
    )
    return parser


class AdmxParser:
    def __init__(
        self,
        *,
        definitions_path: Path,
        languages: Sequence[str] | None = None,
        ignored_admx: Sequence[str] | None = None,
        include_obsolete: bool = False,
        class_filter: Sequence[str] | None = None,
        category_filter: str | None = None,
        policy_filter: str | None = None,
    ) -> None:
        self.definitions_path = definitions_path.expanduser().resolve()
        if not self.definitions_path.is_dir():
            raise FileNotFoundError(
                f"Definitions path '{self.definitions_path}' was not found"
            )
        self.include_obsolete = include_obsolete
        self.ignore_set = {
            re.sub(r'\.admx$', '', item.lower())
            for item in (ignored_admx or [])
        }
        self._language_dirs = {
            p.name.casefold(): p
            for p in self.definitions_path.iterdir()
            if p.is_dir()
        }
        self.languages = self._compute_languages(languages)
        self._string_cache: dict[tuple[str, str], dict[str, str]] = {}
        self._supported_text_cache: dict[tuple[str, str], str] = {}
        self._namespace_files: dict[str, str] = {}
        self._file_prefixes: dict[str, dict[str, str]] = {}
        self._categories: dict[str, dict[str, object]] = {}
        self._category_refs: set[tuple[str, str]] = set()
        self._supported_refs: set[tuple[str, str]] = set()
        self._files: list[tuple[Path, et.Element]] = []
        self._definition_index_built = False
        self.class_filter = {c.lower() for c in (class_filter or [])}
        self.category_filter = (
            category_filter.lower() if category_filter else None
        )
        self.policy_filter = policy_filter.lower() if policy_filter else None

    def parse(self) -> list[dict[str, object]]:
        self._ensure_definition_index()
        records: list[dict[str, object]] = []
        for admx_path, root in self._files:
            start = len(records)
            records.extend(self._parse_admx(admx_path, root))
            LOG.info('%s: %d policies', admx_path.name, len(records) - start)
        return records

    def parse_categories(self) -> dict[str, object]:
        self._ensure_definition_index()
        categories: dict[str, dict[str, object]] = {}
        ignored: dict[str, dict[str, object]] = {}
        for key, definition in self._categories.items():
            owner = key.split(':', 1)[0]
            category = definition.copy()
            parent = str(category['parent'])
            if parent:
                category['parent'] = self._resolve_category_key(parent, owner)
            target = ignored if owner.lower() in self.ignore_set else categories
            target[key] = category

        referenced: list[str] = []
        for owner, ref in sorted(self._category_refs):
            key = self._resolve_category_key(ref, owner)
            referenced.append(key)
            if key not in self._categories:
                name = self._strip_prefix(ref)
                categories[key] = {
                    'name': name,
                    'displayName': name,
                    'parent': '',
                    'file': f'{owner}.admx',
                    'explainText': '',
                    'missing': True,
                }

        referenced.extend(
            str(category['parent']) for category in categories.values()
        )
        while referenced:
            key = referenced.pop()
            if key in ignored:
                categories[key] = ignored.pop(key)
                referenced.append(str(categories[key]['parent']))
        self._attach_category_paths(categories)
        return {
            'source': self.definitions_path.name,
            'categoryCount': len(categories),
            'categories': categories,
        }

    def parse_supported(self) -> list[str]:
        self._ensure_definition_index()
        meanings: dict[str, dict[str, str]] = {}
        for owner, ref in sorted(self._supported_refs):
            code = self._strip_supported_prefix(ref)
            if not code:
                continue
            values = meanings.setdefault(code, {})
            value = self._format_supported(ref, owner)
            if value != code:
                prefix = ref.strip().rpartition(':')[0]
                source = self._reference_owner(prefix, owner)
                values.setdefault(value, f'{source}.admx')
        lines: list[str] = []
        for code, values in meanings.items():
            if len(values) > 1:
                lines.extend(f'{v} ({source})' for v, source in values.items())
            else:
                lines.extend(values or [code])
        return sorted(lines, key=lambda x: x.casefold().replace('_', ' '))

    def _attach_category_paths(
        self, categories: dict[str, dict[str, object]]
    ) -> None:
        resolved: dict[str, list[dict[str, str]]] = {}

        def resolve_path(
            key: str, stack: tuple[str, ...] = ()
        ) -> list[dict[str, str]]:
            if key in resolved:
                return resolved[key]
            category = categories[key]
            current = {
                'key': key,
                'name': str(category['name']),
                'displayName': str(category['displayName']),
            }
            parent = str(category.get('parent') or '')
            if (
                parent
                and parent != key
                and parent in categories
                and parent not in stack
            ):
                path = [*resolve_path(parent, (*stack, key)), current]
            else:
                path = [current]
            resolved[key] = path
            return path

        for key, category in categories.items():
            category['path'] = resolve_path(key)

    def _ensure_definition_index(self) -> None:
        if self._definition_index_built:
            return
        for path in sorted(self.definitions_path.glob('*.admx')):
            if not path.is_file():
                continue
            try:
                root = _load_xml(path)
            except (et.ParseError, ValueError) as exc:
                LOG.warning('Unable to parse %s: %s', path.name, exc)
                continue
            self._index_definitions(root, path)
        for owner, prefixes in self._file_prefixes.items():
            for prefix, namespace in prefixes.items():
                if prefix and namespace not in self._namespace_files:
                    LOG.warning(
                        '%s.admx: missing imported namespace %s',
                        owner,
                        namespace,
                    )
        self._definition_index_built = True

    def _index_definitions(self, root: et.Element, path: Path) -> None:
        owner = path.stem
        prefixes: dict[str, str] = {}
        for node in root.findall('policyNamespaces/*'):
            target = node.get('namespace', '')
            if node.tag == 'target':
                prefixes[''] = target
                self._namespace_files.setdefault(target, owner)
            prefixes[node.get('prefix', '')] = target
        self._file_prefixes[owner] = prefixes
        self._collect_supported_definitions(root, owner)
        for node in root.findall('policies/policy/supportedOn'):
            self._supported_refs.add((owner, node.get('ref', '')))

        for category in root.findall('categories/category'):
            name = self._strip_prefix(category.get('name', '')).strip()
            if not name:
                continue
            parent = category.find('parentCategory')
            display = self._resolve_string(
                category.get('displayName', ''), owner
            )
            explain = self._resolve_string(
                category.get('explainText', ''), owner
            )
            self._categories[f'{owner}:{name}'] = {
                'name': name,
                'displayName': self._clean_text(display) or name,
                'parent': parent.get('ref', '') if parent is not None else '',
                'file': path.name,
                'explainText': self._clean_multiline_text(explain),
            }

        if owner.lower() in self.ignore_set:
            return
        self._files.append((path, root))
        for parent in root.findall('policies/policy/parentCategory'):
            ref = parent.get('ref')
            if ref:
                self._category_refs.add((owner, ref))

    def _reference_owner(self, prefix: str, owner: str) -> str | None:
        if not prefix:
            return owner
        namespace = self._file_prefixes[owner].get(prefix)
        return self._namespace_files.get(namespace) if namespace else None

    def _resolve_category_key(self, ref: str, owner: str) -> str:
        prefix, _, name = ref.strip().rpartition(':')
        source = self._reference_owner(prefix, owner)
        if source is None:
            source = '?' + self._file_prefixes[owner].get(prefix, prefix)
        return f'{source}:{name}'

    def _parse_admx(
        self, admx_path: Path, root: et.Element
    ) -> Iterable[dict[str, object]]:
        target_namespace = self._file_prefixes[admx_path.stem].get('', '')
        policies_node = root.find('policies')
        if policies_node is None:
            return

        for policy in policies_node.findall('policy'):
            policy_name = policy.get('name', '')
            policy_class = policy.get('class', '')
            if (
                self.class_filter
                and policy_class.lower() not in self.class_filter
            ):
                continue

            display_name = self._clean_text(
                self._resolve_string(
                    policy.get('displayName', ''), admx_path.stem
                )
            )
            if (
                self.policy_filter
                and self.policy_filter not in policy_name.lower()
                and self.policy_filter not in display_name.lower()
            ):
                continue

            category_name = ''
            category_key = ''
            parent_category = policy.find('parentCategory')
            if parent_category is not None:
                category_name = self._strip_prefix(
                    parent_category.get('ref', '')
                )
                category_key = self._resolve_category_key(
                    parent_category.get('ref', ''), admx_path.stem
                )

            if (
                self.category_filter
                and self.category_filter not in category_name.lower()
            ):
                continue

            explanation = policy.get('explainText', '')
            if not self.include_obsolete:
                ref = STRING_TOKEN.fullmatch(explanation)
                english = (
                    self._get_string(admx_path.stem, ref['id'], ['en-US'])
                    if ref
                    else explanation
                )
                if english and OBSOLETE_POLICY.search(english):
                    continue
            localized = self._resolve_string(explanation, admx_path.stem)
            explain_text = self._clean_multiline_text(localized)
            supported = self._extract_supported(policy, admx_path.stem)

            value_field = policy.get('valueName')
            elements = self._parse_elements(
                policy, admx_path.stem, policy_class
            )
            records = {
                'File': admx_path.name,
                'CategoryName': category_name,
                'CategoryKey': category_key,
                'PolicyName': policy_name,
                'Class': policy_class,
                'NameSpace': target_namespace,
                'Supported': supported or 'Not specified',
                'DisplayName': display_name,
                'ExplainText': explain_text,
                'KeyPath': self._build_key_paths(
                    policy_class, policy.get('key', '')
                ),
            }
            if policy.get('clientExtension'):
                records['ClientExtension'] = policy.get('clientExtension')
            # "" is the key's default value
            if value_field is not None:
                records['ValueName'] = value_field
            records['Elements'] = elements
            yield records

    def _collect_supported_definitions(
        self, root: Any, admx_base_name: str
    ) -> None:
        supported_node = root.find('supportedOn')
        if supported_node is None:
            return
        for definition in supported_node.iter():
            raw_name = definition.get('name', '')
            if not raw_name:
                continue
            resolved = self._clean_text(
                self._resolve_string(
                    definition.get('displayName', ''), admx_base_name
                )
            )
            if resolved:
                self._supported_text_cache[admx_base_name, raw_name] = resolved

    def _parse_elements(
        self,
        policy: Any,
        admx_base_name: str,
        policy_class: str,
    ) -> list[dict[str, object]]:
        result: list[dict[str, object]] = []
        elements_node = policy.find('elements')
        if elements_node is not None:
            for element in elements_node:
                tag = element.tag
                record: dict[str, object] = {
                    'Type': tag[0].upper() + tag[1:],
                    'ValueName': element.get('valueName'),
                }
                if tag in ('decimal', 'longDecimal'):
                    record['MinValue'] = element.get('minValue') or '0'
                    record['MaxValue'] = (
                        element.get('maxValue')
                        or element.get('maxvalue')
                        or '9999'
                    )
                elif tag == 'boolean':
                    # without trueValue gpedit writes decimal 1, without falseValue it deletes the value
                    for label, default in (
                        ('True', {'ValueType': 'Decimal', 'Data': '1'}),
                        ('False', {'ValueType': 'Delete'}),
                    ):
                        value = self._extract_typed_value(
                            element.find(f'{label.lower()}Value')
                        )
                        if not value:
                            value = default
                        record[f'{label}Type'] = value['ValueType']
                        if 'Data' in value:
                            record[f'{label}Value'] = value['Data']
                        value_list = self._parse_value_list(
                            element.find(f'{label.lower()}List'),
                            policy_class,
                        )
                        if value_list:
                            record[f'{label}List'] = value_list
                elif tag == 'enum':
                    items = []
                    for item in element.findall('item'):
                        display_name = self._clean_text(
                            self._resolve_string(
                                item.get('displayName', ''), admx_base_name
                            )
                        )
                        item_record: dict[str, object] = {
                            'DisplayName': display_name
                        }
                        item_record.update(
                            self._extract_typed_value(item.find('value'))
                        )
                        value_list = self._parse_value_list(
                            item.find('valueList'), policy_class
                        )
                        if value_list:
                            item_record['ValueList'] = value_list
                        items.append(item_record)
                    record['Items'] = items
                elif tag not in ('text', 'multiText', 'list'):
                    continue
                self._add_element_metadata(record, element, policy_class)
                result.append(record)

        for tag_name, label in (
            ('enabledValue', 'EnabledValue'),
            ('disabledValue', 'DisabledValue'),
        ):
            value = self._extract_typed_value(policy.find(tag_name))
            if value:
                result.append({'Type': label, **value})

        for tag_name, label in (
            ('enabledList', 'EnabledList'),
            ('disabledList', 'DisabledList'),
        ):
            for item in self._parse_value_list(
                policy.find(tag_name), policy_class
            ):
                result.append({'Type': label, **item})

        return result

    def _parse_value_list(
        self, list_node: Any | None, policy_class: str
    ) -> list[dict[str, object]]:
        if list_node is None:
            return []
        default_key = list_node.get('defaultKey')
        return [
            self._parse_value_list_item(item, policy_class, default_key)
            for item in list_node.findall('item')
        ]

    def _parse_value_list_item(
        self, item: Any, policy_class: str, default_key: str | None
    ) -> dict[str, object]:
        record: dict[str, object] = {
            'ValueName': item.get('valueName'),
        }
        key = item.get('key') or default_key
        if key:
            record['KeyPath'] = self._build_key_paths(policy_class, key)
        record.update(self._extract_typed_value(item.find('value')))
        return record

    def _add_element_metadata(
        self,
        record: dict[str, object],
        element: Any,
        policy_class: str,
    ) -> None:
        for source, target in ELEMENT_ATTRIBUTES.items():
            value = element.get(source)
            if value is None:
                continue
            record[target] = (
                self._parse_bool(value) if source in BOOL_ATTRIBUTES else value
            )

        key = element.get('key')
        if key:
            record['KeyPath'] = self._build_key_paths(policy_class, key)

    def _extract_typed_value(self, node: Any | None) -> dict[str, str]:
        if node is None:
            return {}
        for child in node:
            tag = child.tag
            if tag in ('decimal', 'longDecimal'):
                return {
                    'ValueType': 'LongDecimal'
                    if tag == 'longDecimal'
                    else 'Decimal',
                    'Data': child.get('value', ''),
                }
            if tag == 'string':
                return {'ValueType': 'String', 'Data': child.text or ''}
            if tag == 'delete':
                return {'ValueType': 'Delete'}
        return {}

    def _resolve_string(
        self,
        raw_value: str,
        admx_base_name: str,
    ) -> str:
        if not raw_value:
            return ''

        def replace(match: Match[str]) -> str:
            string_id = match.group('id')
            text = self._get_string(admx_base_name, string_id)
            return text if text is not None else string_id

        return STRING_TOKEN.sub(replace, raw_value)

    def _get_string(
        self,
        admx_base_name: str,
        string_id: str,
        languages: Sequence[str] | None = None,
    ) -> str | None:
        for language in languages or self.languages:
            cache_key = (admx_base_name.lower(), language.lower())
            table = self._string_cache.get(cache_key)
            if table is None:
                table = self._load_adml_strings(admx_base_name, language)
                self._string_cache[cache_key] = table
            if string_id in table:
                return table[string_id]
        return None

    def _load_adml_strings(
        self, admx_base_name: str, language: str
    ) -> dict[str, str]:
        directory = self._language_dirs.get(language.casefold())
        if directory is None:
            return {}
        adml_path = directory / f'{admx_base_name}.adml'
        if not adml_path.exists():
            return {}
        try:
            root = _load_xml(adml_path)
        except (et.ParseError, ValueError) as exc:
            LOG.warning('Unable to parse ADML %s: %s', adml_path.name, exc)
            return {}
        string_table = root.find('.//stringTable')
        if string_table is None:
            return {}
        table: dict[str, str] = {}
        for node in string_table.findall('string'):
            string_id = node.get('id')
            if not string_id:
                continue
            table[string_id] = self._normalize_quotes(
                self._node_text(node)
            ).strip()
        return table

    def _extract_supported(self, policy: Any, admx_base_name: str) -> str:
        supported_node = policy.find('supportedOn')
        if supported_node is None:
            return ''
        return self._format_supported(
            supported_node.get('ref', ''), admx_base_name
        )

    def _format_supported(self, ref: str, admx_base_name: str) -> str:
        code = self._strip_supported_prefix(ref)
        description = self._lookup_supported_description(ref, admx_base_name)
        if code and description:
            if description.casefold() in (
                code.casefold(),
                f'supported_{code}'.casefold(),
            ):
                return code
            return f'{code} - {description}'
        return description or code

    def _lookup_supported_description(
        self, ref: str, admx_base_name: str
    ) -> str | None:
        prefix, _, name = ref.strip().rpartition(':')
        owner = self._reference_owner(prefix, admx_base_name)
        if not owner or not name:
            return None
        label = self._supported_text_cache.get((owner, name))
        if label is not None:
            return label
        fallback = self._get_string(owner, name)
        return self._clean_text(fallback) if fallback is not None else None

    def _compute_languages(self, explicit: Sequence[str] | None) -> list[str]:
        if explicit:
            chosen = list(dict.fromkeys(explicit))
            for language in chosen:
                if language.casefold() not in self._language_dirs:
                    LOG.warning('Language directory not found: %s', language)
            return chosen
        discovered = sorted(
            path.name
            for name, path in self._language_dirs.items()
            if name != 'en-us'
        )
        return [*discovered, 'en-US']

    def _node_text(self, node: Any) -> str:
        return ''.join(node.itertext()) if node is not None else ''

    def _normalize_quotes(self, value: str) -> str:
        return (value or '').translate(SMART_DOUBLE_QUOTES)

    def _clean_text(self, value: str) -> str:
        # some texts end with a zero width space
        text = self._normalize_quotes(value).replace('\u200b', '')
        return re.sub(r'\s+', ' ', text).strip()

    def _clean_multiline_text(self, value: str) -> str:
        normalized = (
            self._normalize_quotes(value)
            .replace('\r\n', '\n')
            .replace('\r', '\n')
        )
        lines = [
            re.sub(r'[ \t\f\v]+', ' ', line).strip()
            for line in normalized.split('\n')
        ]
        while lines and not lines[0]:
            lines.pop(0)
        while lines and not lines[-1]:
            lines.pop()
        cleaned: list[str] = []
        blank_seen = False
        for line in lines:
            if line:
                cleaned.append(line)
                blank_seen = False
            elif not blank_seen:
                cleaned.append('')
                blank_seen = True
        return '\n'.join(cleaned)

    def _parse_bool(self, value: str) -> bool:
        return value.strip().lower() in ('true', '1')

    def _strip_prefix(self, value: str) -> str:
        return value.split(':', 1)[1] if ':' in value else value

    def _strip_supported_prefix(self, value: str) -> str:
        trimmed = self._strip_prefix((value or '').strip())
        upper = trimmed.upper()
        if upper.startswith('SUPPORTED_'):
            return trimmed[len('SUPPORTED_') :]
        return trimmed

    def _build_key_paths(self, policy_class: str, key_path: str) -> list[str]:
        if not key_path:
            return []
        normalized = key_path.strip('\\')
        hive_map = {
            'machine': ['HKLM'],
            'user': ['HKCU'],
            'both': ['HKLM', 'HKCU'],
        }
        hives = hive_map.get((policy_class or '').lower())
        if not hives:
            hives = ['HKLM']
        return [f'{hive}\\{normalized}' for hive in hives]


def print_summary(policies: list[dict[str, object]]) -> None:
    if not policies:
        return
    total = len(policies)
    counter = Counter(
        str(policy.get('Class') or 'Unknown') for policy in policies
    )
    summary = ', '.join(
        f'{key}: {counter[key]}' for key in sorted(counter.keys())
    )
    print()
    print(f'Policies: {total}')
    print(f'By Class: {summary}')


def _serialize_json(payload: object, *, pretty: bool) -> str:
    if not pretty:
        return json.dumps(payload, separators=(',', ':'))
    if isinstance(payload, list):
        return _format_policies(payload)
    return json.dumps(payload, indent=2)


def _format_policies(policies: list[dict[str, Any]]) -> str:
    if not policies:
        return '[]'
    blocks = []
    for policy in policies:
        # Elements is always the last key, so the block ends with "[]\n}"
        block = json.dumps({**policy, 'Elements': []}, indent=2)
        if policy['Elements']:
            rows = ',\n'.join(map(_format_element, policy['Elements']))
            block = f'{block[:-3]}\n{rows}\n  ]\n}}'
        blocks.append('  ' + block.replace('\n', '\n  '))
    return '[\n' + ',\n'.join(blocks) + '\n]'


def _format_element(element: dict[str, object]) -> str:
    fields = []
    end = ' }'
    for key, value in element.items():
        text = json.dumps(value)
        if isinstance(value, list):
            end = '\n    }'
            if value:
                rows = ',\n'.join(f'        {_inline(row)}' for row in value)
                text = f'[\n{rows}\n      ]'
        fields.append(f'"{key}": {text}')
    return '    { ' + ', '.join(fields) + end


def _inline(value: object) -> str:
    text = json.dumps(value)
    return f'{{ {text[1:-1]} }}' if isinstance(value, dict) else text


def _output_path(path: Path) -> Path:
    if os.name == 'nt' and any(
        part != '..' and part.endswith((' ', '.')) for part in path.parts
    ):
        raise ValueError(f'Invalid Windows output path: {path}')
    return path.resolve()


def _write_exports(exports: list[tuple[Path, str]]) -> None:
    outputs = [(_output_path(path), text) for path, text in exports]
    for (first, _), (second, _) in combinations(outputs, 2):
        if (
            first == second
            or first in second.parents
            or second in first.parents
            or (first.exists() and second.exists() and first.samefile(second))
        ):
            raise ValueError('Outputs must be distinct files')
    for path, _ in outputs:
        if path.exists() and not path.is_file():
            raise ValueError(f'Output is not a regular file: {path}')
    for path, _ in outputs:
        path.parent.mkdir(parents=True, exist_ok=True)

    staged = []
    try:
        for path, text in outputs:
            temp = path.with_name(f'{path.name}.{os.getpid()}.tmp')
            with temp.open('x', encoding='utf-8') as file:
                staged.append((temp, path))
                file.write(text)
        for temp, path in staged:
            temp.replace(path)
    finally:
        for temp, _ in staged:
            temp.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_argument_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format='%(message)s')

    if args.format == 'yaml' and yaml is None:
        raise SystemExit(
            "YAML output requires the 'PyYAML' package. Install it with 'pip install pyyaml'"
        )

    admx_parser = AdmxParser(
        definitions_path=args.definitions,
        languages=args.languages,
        ignored_admx=args.ignored_admx,
        include_obsolete=args.include_obsolete,
        class_filter=args.class_filter,
        category_filter=args.category_filter,
        policy_filter=args.policy_filter,
    )
    policies = admx_parser.parse()
    categories = admx_parser.parse_categories()

    output_path = args.output or Path(f'policies.{args.format}')
    categories_output_path = args.categories_output
    if categories_output_path is None:
        categories_output_path = output_path.parent / 'policyCategories.json'
    pretty = not args.compress or args.format == 'yaml'
    if args.format == 'yaml':
        if args.compress:
            LOG.info('--compress is ignored for YAML output')
        serialized = yaml.safe_dump(
            policies,
            sort_keys=False,
            allow_unicode=True,
            default_flow_style=False,
        )
    else:
        serialized = _serialize_json(policies, pretty=pretty)
    exports = [
        (output_path, serialized),
        (categories_output_path, _serialize_json(categories, pretty=pretty)),
    ]
    if args.supported_output:
        supported = admx_parser.parse_supported()
        exports.append((args.supported_output, '\n'.join([*supported, ''])))
    try:
        _write_exports(exports)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    print(f'Wrote {len(policies)} policies to {output_path}')
    print(
        f'Wrote {categories["categoryCount"]} categories to {categories_output_path}'
    )
    if args.supported_output:
        print(
            f'Wrote {len(supported)} supported IDs to {args.supported_output}'
        )
    print_summary(policies)

    return 0


if __name__ == '__main__':
    if (
        isinstance(sys.stdout, io.TextIOWrapper)
        and sys.stdout.errors == 'strict'
    ):
        sys.stdout.reconfigure(errors='backslashreplace')
    raise SystemExit(main())
