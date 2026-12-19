# (C) 2026 Noverse (nohuto). All Rights Reserved.
# https://github.com/nohuto
# https://discord.gg/E2ybG4j9jU

import argparse
import io
import json
import logging
import os
import re
import shutil
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp
from typing import (
    Any,
    Dict,
    Iterable,
    List,
    Match,
    Optional,
    Sequence,
    Set,
    Tuple,
    cast,
)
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
UNICODE_ENCODING_PATTERN = re.compile(
    rb"encoding\s*=\s*(?P<quote>['\"])unicode(?P=quote)", re.IGNORECASE
)
UNICODE_ENCODING_TEXT_PATTERN = re.compile(
    r"encoding\s*=\s*(?P<quote>['\"])unicode(?P=quote)", re.IGNORECASE
)
INLINE_ELEMENTS_PATTERN = re.compile(
    r'(?P<indent>[ \t]*)"Elements": "(?P<marker>__INLINE_ELEMENTS_\d+__)"(?P<trailing>,?)'
)
SMART_DOUBLE_QUOTES = str.maketrans(
    {
        '\u201c': '"',
        '\u201d': '"',
        '\u201e': '"',
        '\u201f': '"',
    }
)


def _load_xml_tree(path: Path) -> 'et.ElementTree[Any]':
    try:
        return et.parse(path)
    except LookupError:
        raw = path.read_bytes()
        fixed = _normalize_unicode_encoding(raw)
        if fixed is not None:
            return et.parse(io.BytesIO(fixed))
        raise


def _normalize_unicode_encoding(raw: bytes) -> Optional[bytes]:
    if UNICODE_ENCODING_PATTERN.search(raw):

        def repl(match: Match[bytes]) -> bytes:
            quote = match.group('quote')
            return b'encoding=' + quote + b'utf-16' + quote

        return UNICODE_ENCODING_PATTERN.sub(repl, raw, count=1)

    for encoding in ('utf-16', 'utf-16-le', 'utf-16-be'):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if UNICODE_ENCODING_TEXT_PATTERN.search(text):

            def repl_text(match: Match[str]) -> str:
                quote = match.group('quote')
                return f'encoding={quote}utf-16{quote}'

            text = UNICODE_ENCODING_TEXT_PATTERN.sub(repl_text, text, count=1)
            return text.encode(encoding)
    return None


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
        languages: Optional[Sequence[str]] = None,
        ignored_admx: Optional[Sequence[str]] = None,
        include_obsolete: bool = False,
        class_filter: Optional[Sequence[str]] = None,
        category_filter: Optional[str] = None,
        policy_filter: Optional[str] = None,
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
        self._string_cache: Dict[Tuple[str, str], Dict[str, str]] = {}
        self._supported_text_cache: Dict[Tuple[str, str], str] = {}
        self._namespace_files: Dict[str, str] = {}
        self._file_prefixes: Dict[str, Dict[str, str]] = {}
        self._categories: Dict[str, Dict[str, object]] = {}
        self._category_refs: Set[Tuple[str, str]] = set()
        self._files: List[Path] = []
        self._definition_index_built = False
        self.class_filter = {c.lower() for c in (class_filter or [])}
        self.category_filter = (
            category_filter.lower() if category_filter else None
        )
        self.policy_filter = policy_filter.lower() if policy_filter else None

    def parse(self) -> List[Dict[str, object]]:
        self._ensure_definition_index()
        records: List[Dict[str, object]] = []
        for admx_path in self._files:
            start = len(records)
            records.extend(self._parse_admx(admx_path))
            LOG.info('%s: %d policies', admx_path.name, len(records) - start)
        return records

    def parse_categories(self) -> Dict[str, object]:
        self._ensure_definition_index()
        categories: Dict[str, Dict[str, object]] = {}
        ignored: Dict[str, Dict[str, object]] = {}
        for key, definition in self._categories.items():
            owner = key.split(':', 1)[0]
            category = definition.copy()
            parent = str(category['parent'])
            if parent:
                category['parent'] = self._resolve_category_key(parent, owner)
            target = ignored if owner.lower() in self.ignore_set else categories
            target[key] = category

        referenced: List[str] = []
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

    def _attach_category_paths(
        self, categories: Dict[str, Dict[str, object]]
    ) -> None:
        resolved: Dict[str, List[Dict[str, str]]] = {}

        def resolve_path(
            key: str, stack: Tuple[str, ...] = ()
        ) -> List[Dict[str, str]]:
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

    def _read_admx(self, path: Path) -> Optional[et.Element]:
        try:
            return cast(et.Element, _load_xml_tree(path).getroot())
        except (et.ParseError, LookupError) as exc:
            LOG.warning('Unable to parse %s: %s', path.name, exc)
            return None

    def _ensure_definition_index(self) -> None:
        if self._definition_index_built:
            return
        for path in sorted(self.definitions_path.glob('*.admx')):
            if not path.is_file():
                continue
            root = self._read_admx(path)
            if root is None:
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
        namespace = self._extract_namespace(root)
        q = lambda tag: f'{{{namespace}}}{tag}' if namespace else tag
        owner = path.stem
        prefixes: Dict[str, str] = {}
        for node in root.findall(f'{q("policyNamespaces")}/*'):
            target = node.get('namespace', '')
            if self._local_name(node.tag) == 'target':
                prefixes[''] = target
                self._namespace_files.setdefault(target, owner)
            prefixes[node.get('prefix', '')] = target
        self._file_prefixes[owner] = prefixes
        self._collect_supported_definitions(root, q, owner)

        for category in root.findall(f'{q("categories")}/{q("category")}'):
            name = self._strip_prefix(category.get('name', '')).strip()
            if not name:
                continue
            parent = category.find(q('parentCategory'))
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
        self._files.append(path)
        for parent in root.findall(
            f'{q("policies")}/{q("policy")}/{q("parentCategory")}'
        ):
            ref = parent.get('ref')
            if ref:
                self._category_refs.add((owner, ref))

    def _reference_owner(self, prefix: str, owner: str) -> Optional[str]:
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

    def _parse_admx(self, admx_path: Path) -> Iterable[Dict[str, object]]:
        root = self._read_admx(admx_path)
        if root is None:
            return
        namespace = self._extract_namespace(root)
        q = lambda tag: f'{{{namespace}}}{tag}' if namespace else tag
        target_namespace = self._file_prefixes[admx_path.stem].get('', '')
        policies_node = root.find(q('policies'))
        if policies_node is None:
            return

        for policy in policies_node.findall(q('policy')):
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
            parent_category = policy.find(q('parentCategory'))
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
            supported = self._extract_supported(policy, q, admx_path.stem)

            value_field = policy.get('valueName')
            elements = self._parse_elements(
                policy, q, admx_path.stem, policy_class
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
        self, root: Any, q, admx_base_name: str
    ) -> None:
        supported_node = root.find(q('supportedOn'))
        if supported_node is None:
            return
        for definition in supported_node.iter():
            raw_name = definition.get('name', '')
            if not raw_name:
                continue
            display_value = definition.get('displayName', '')
            if not display_value:
                display_node = definition.find(q('displayName'))
                if display_node is not None:
                    display_value = display_node.text or ''
            resolved = self._clean_text(
                self._resolve_string(display_value, admx_base_name)
            )
            if resolved:
                self._supported_text_cache[admx_base_name, raw_name] = resolved

    def _parse_elements(
        self,
        policy: Any,
        q,
        admx_base_name: str,
        policy_class: str,
    ) -> List[Dict[str, object]]:
        result: List[Dict[str, object]] = []
        elements_node = policy.find(q('elements'))
        if elements_node is not None:
            for element in elements_node:
                tag = self._local_name(element.tag)
                record: Dict[str, object] = {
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
                            element.find(q(f'{label.lower()}Value'))
                        )
                        if not value:
                            value = default
                        record[f'{label}Type'] = value['ValueType']
                        if 'Data' in value:
                            record[f'{label}Value'] = value['Data']
                        value_list = self._parse_value_list(
                            element.find(q(f'{label.lower()}List')),
                            q,
                            policy_class,
                        )
                        if value_list:
                            record[f'{label}List'] = value_list
                elif tag == 'enum':
                    items = []
                    for item in element.findall(q('item')):
                        display_name = self._clean_text(
                            self._resolve_string(
                                item.get('displayName', ''), admx_base_name
                            )
                        )
                        item_record: Dict[str, object] = {
                            'DisplayName': display_name
                        }
                        item_record.update(
                            self._extract_typed_value(item.find(q('value')))
                        )
                        value_list = self._parse_value_list(
                            item.find(q('valueList')), q, policy_class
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
            value = self._extract_typed_value(policy.find(q(tag_name)))
            if value:
                result.append({'Type': label, **value})

        for tag_name, label in (
            ('enabledList', 'EnabledList'),
            ('disabledList', 'DisabledList'),
        ):
            for item in self._parse_value_list(
                policy.find(q(tag_name)), q, policy_class
            ):
                result.append({'Type': label, **item})

        return result

    def _parse_value_list(
        self, list_node: Optional[Any], q, policy_class: str
    ) -> List[Dict[str, object]]:
        if list_node is None:
            return []
        default_key = list_node.get('defaultKey')
        return [
            self._parse_value_list_item(item, q, policy_class, default_key)
            for item in list_node.findall(q('item'))
        ]

    def _parse_value_list_item(
        self, item: Any, q, policy_class: str, default_key: Optional[str]
    ) -> Dict[str, object]:
        record: Dict[str, object] = {
            'ValueName': item.get('valueName'),
        }
        key = item.get('key') or default_key
        if key:
            record['KeyPath'] = self._build_key_paths(policy_class, key)
        record.update(self._extract_typed_value(item.find(q('value'))))
        return record

    def _add_element_metadata(
        self,
        record: Dict[str, object],
        element: Any,
        policy_class: str,
    ) -> None:
        attr_map = {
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
        bool_fields = {
            'required',
            'expandable',
            'storeAsText',
            'additive',
            'explicitValue',
            'soft',
        }
        for source, target in attr_map.items():
            if source not in element.attrib:
                continue
            value = element.get(source)
            if value is None:
                continue
            record[target] = (
                self._parse_bool(value) if source in bool_fields else value
            )

        key = element.get('key')
        if key:
            record['KeyPath'] = self._build_key_paths(policy_class, key)

    def _extract_typed_value(self, node: Optional[Any]) -> Dict[str, str]:
        if node is None:
            return {}
        for child in node:
            tag = self._local_name(child.tag)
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
        languages: Optional[Sequence[str]] = None,
    ) -> Optional[str]:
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
    ) -> Dict[str, str]:
        directory = self._language_dirs.get(language.casefold())
        if directory is None:
            return {}
        adml_path = directory / f'{admx_base_name}.adml'
        if not adml_path.exists():
            return {}
        try:
            tree = _load_xml_tree(adml_path)
        except et.ParseError as exc:
            LOG.warning(f'Unable to parse ADML {adml_path.name}: {exc}')
            return {}
        except LookupError as exc:
            LOG.warning(f'Unsupported ADML encoding in {adml_path.name}: {exc}')
            return {}
        root = cast(et.Element, tree.getroot())
        namespace = self._extract_namespace(root)
        q = lambda tag: f'{{{namespace}}}{tag}' if namespace else tag
        string_table = root.find(f'.//{q("stringTable")}')
        if string_table is None:
            return {}
        table: Dict[str, str] = {}
        for node in string_table.findall(q('string')):
            string_id = node.get('id')
            if not string_id:
                continue
            table[string_id] = self._normalize_quotes(
                self._node_text(node)
            ).strip()
        return table

    def _extract_supported(self, policy: Any, q, admx_base_name: str) -> str:
        supported_node = policy.find(q('supportedOn'))
        if supported_node is None:
            return ''
        ref = supported_node.get('ref', '')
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
    ) -> Optional[str]:
        prefix, _, name = ref.strip().rpartition(':')
        owner = self._reference_owner(prefix, admx_base_name)
        if not owner or not name:
            return None
        label = self._supported_text_cache.get((owner, name))
        if label is not None:
            return label
        fallback = self._get_string(owner, name)
        return self._clean_text(fallback) if fallback is not None else None

    def _compute_languages(
        self, explicit: Optional[Sequence[str]]
    ) -> List[str]:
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

    def _extract_namespace(self, node: Any) -> str:
        if '}' in node.tag:
            return node.tag.split('}', 1)[0].strip('{')
        return ''

    def _local_name(self, tag: str) -> str:
        return tag.split('}', 1)[1] if '}' in tag else tag

    def _node_text(self, node: Any) -> str:
        return ''.join(node.itertext()) if node is not None else ''

    def _normalize_quotes(self, value: str) -> str:
        return (value or '').translate(SMART_DOUBLE_QUOTES)

    def _clean_text(self, value: str) -> str:
        return re.sub(r'\s+', ' ', self._normalize_quotes(value)).strip()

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
        cleaned: List[str] = []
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

    def _build_key_paths(self, policy_class: str, key_path: str) -> List[str]:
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


def print_summary(policies: List[Dict[str, object]]) -> None:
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
    if not isinstance(payload, list):
        return json.dumps(payload, indent=2)
    prepared_payload, inline_map = _prepare_inline_elements(payload)
    serialized = json.dumps(prepared_payload, indent=2)
    if not inline_map:
        return serialized
    return _inject_inline_elements(serialized, inline_map, indent_width=2)


def _prepare_inline_elements(payload: List[Dict[str, object]]):
    inline_map: Dict[str, List[Dict[str, object]]] = {}
    prepared: List[Dict[str, object]] = []
    for policy in payload:
        record = dict(policy)
        elements = record.get('Elements')
        if isinstance(elements, list):
            marker = f'__INLINE_ELEMENTS_{len(inline_map)}__'
            inline_map[marker] = elements
            record['Elements'] = marker
        prepared.append(record)
    return prepared, inline_map


def _inject_inline_elements(
    serialized: str,
    inline_map: Dict[str, List[Dict[str, object]]],
    *,
    indent_width: int,
) -> str:
    def replacer(match: Match[str]) -> str:
        marker = match.group('marker')
        elements = inline_map.get(marker)
        if elements is None:
            return match.group(0)
        indent = match.group('indent')
        trailing = match.group('trailing')
        formatted = _format_inline_elements(elements, indent, indent_width)
        return f'{indent}"Elements": {formatted}{trailing}'

    return INLINE_ELEMENTS_PATTERN.sub(replacer, serialized)


def _format_inline_elements(
    elements: List[Dict[str, object]], indent: str, indent_width: int
) -> str:
    if not elements:
        return '[]'
    indent_unit = ' ' * indent_width
    inner_indent = indent + indent_unit
    encoded_items = [
        _format_inline_element(element, inner_indent, indent_width)
        for element in elements
    ]
    body = ',\n'.join(encoded_items)
    return '[\n' + body + '\n' + indent + ']'


def _format_inline_element(
    element: Dict[str, object], element_indent: str, indent_width: int
) -> str:
    encoded = _inline_object_string(element)
    nested = {
        key: value for key, value in element.items() if isinstance(value, list)
    }
    if not nested:
        return f'{element_indent}{encoded}'
    for key, value in nested.items():
        formatted_list = _format_nested_list(
            value, element_indent, indent_width
        )
        raw = json.dumps(value, separators=(', ', ': '))
        encoded = encoded.replace(
            f'"{key}": {raw}', f'"{key}": {formatted_list}', 1
        )
    if encoded.endswith(' }'):
        encoded = encoded[:-2] + '\n' + element_indent + '}'
    return f'{element_indent}{encoded}'


def _format_nested_list(
    values: List[object], element_indent: str, indent_width: int
) -> str:
    if not values:
        return '[]'
    indent_unit = ' ' * indent_width
    list_indent = element_indent + indent_unit
    entry_indent = element_indent + (indent_unit * 2)
    formatted_entries = []
    for entry in values:
        if isinstance(entry, dict):
            entry_text = _inline_object_string(entry)
        else:
            entry_text = json.dumps(entry)
        formatted_entries.append(f'{entry_indent}{entry_text}')
    return '[\n' + ',\n'.join(formatted_entries) + '\n' + list_indent + ']'


def _inline_object_string(value: Dict[str, object]) -> str:
    encoded = json.dumps(value, separators=(', ', ': '))
    if encoded.startswith('{') and encoded.endswith('}'):
        inner = encoded[1:-1].strip()
        encoded = f'{{ {inner} }}'
    return encoded


def _output_path(path: Path) -> Path:
    if os.name == 'nt' and any(
        part != '..' and part.endswith((' ', '.')) for part in path.parts
    ):
        raise ValueError(f'Invalid Windows output path: {path}')
    return path.resolve()


def _write_exports(
    policies_path: Path, policies: str, categories_path: Path, categories: str
) -> None:
    first, second = _output_path(policies_path), _output_path(categories_path)
    if (
        first == second
        or first in second.parents
        or second in first.parents
        or (first.exists() and second.exists() and first.samefile(second))
    ):
        raise ValueError('Policy and category outputs must be distinct files')
    for path in (first, second):
        if path.exists() and not path.is_file():
            raise ValueError(f'Output is not a regular file: {path}')
    for path in (first, second):
        path.parent.mkdir(parents=True, exist_ok=True)

    with TemporaryDirectory(dir=second.parent) as temp:
        staged_categories = Path(temp) / 'categories'
        staged_categories.write_text(categories, encoding='utf-8')
        stage = Path(mkdtemp(dir=first.parent))
        staged_policies = stage / 'policies'
        backup = stage / 'previous'
        keep_backup = False
        try:
            staged_policies.write_text(policies, encoding='utf-8')
            had_previous = first.exists()
            if had_previous:
                shutil.copy2(first, backup)
            staged_policies.replace(first)
            try:
                staged_categories.replace(second)
            except (OSError, KeyboardInterrupt):
                if had_previous:
                    keep_backup = True
                    backup.replace(first)
                    keep_backup = False
                else:
                    first.unlink()
                raise
        finally:
            if keep_backup:
                LOG.error(
                    'Rollback failed. Previous policies saved at %s', backup
                )
            else:
                shutil.rmtree(stage)


def main(argv: Optional[Sequence[str]] = None) -> int:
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
    try:
        _write_exports(
            output_path,
            serialized,
            categories_output_path,
            _serialize_json(categories, pretty=pretty),
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    print(f'Wrote {len(policies)} policies to {output_path}')
    print(
        f'Wrote {categories["categoryCount"]} categories to {categories_output_path}'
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
