import contextlib
import io
import json
import logging
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

import admx_parser

BASE = r"""<policyDefinitions xmlns="urn:test">
<policyNamespaces><target prefix="b" namespace="Test.Base"/></policyNamespaces>
<supportedOn><definitions>
  <definition name="SUPPORTED_Win" displayName="At least Windows 11 &#x200B;"/>
  <definition name="SUPPORTED_Both" displayName="Base meaning"/>
</definitions></supportedOn>
<categories><category name="Root" displayName="Root name"/></categories>
<policies><policy name="Other" class="Machine" key="K">
  <parentCategory ref="Root"/><supportedOn ref="SUPPORTED_Both"/>
</policy></policies>
</policyDefinitions>"""

MAIN = r"""<?xml version="1.0" encoding="unicode"?>
<policyDefinitions xmlns="urn:test">
<policyNamespaces>
  <target prefix="m" namespace="Test.Main"/>
  <using prefix="base" namespace="Test.Base"/>
</policyNamespaces>
<supportedOn><definitions>
  <definition name="SUPPORTED_Both" displayName="Main meaning"/>
</definitions></supportedOn>
<categories><category name="Child" displayName="$(string.Child)">
  <parentCategory ref="base:Root"/>
</category></categories>
<policies>
<policy name="Full" class="Both" displayName="$(string.Full)"
    explainText="$(string.Help)" key="Software\Test" valueName="Main">
  <parentCategory ref="m:Child"/><supportedOn ref="base:SUPPORTED_Win"/>
  <enabledValue><decimal value="1"/></enabledValue>
  <disabledValue><delete/></disabledValue>
  <elements>
    <boolean valueName="Flag" key="Software\Test">
      <trueValue><string>on</string></trueValue>
      <trueList><item key="Software\Test" valueName="Extra">
        <value><decimal value="5"/></value>
      </item></trueList>
    </boolean>
    <enum valueName="Mode" required="true">
      <item displayName="$(string.Fast)"><value><decimal value="2"/></value></item>
    </enum>
    <decimal valueName="Size" maxValue="50"/>
  </elements>
</policy>
<policy name="Old" class="Machine" explainText="$(string.Old)" key="K">
  <supportedOn ref="m:SUPPORTED_Both"/>
</policy>
<policy name="Bare" class="User" key="K">
  <supportedOn ref="m:SUPPORTED_Unknown"/>
</policy>
</policies>
</policyDefinitions>"""

STRINGS = """<policyDefinitionResources xmlns="urn:test"><resources><stringTable>
<string id="Child">Child name</string>
<string id="Full">Full \u201cpolicy\u201d</string>
<string id="Help">First  line\n\n\nSecond line</string>
<string id="Old">This policy setting is deprecated.</string>
<string id="Fast">Fast</string>
</stringTable></resources></policyDefinitionResources>"""

KEYS = ['HKLM\\Software\\Test', 'HKCU\\Software\\Test']
FULL = {
    'File': 'Main.admx',
    'CategoryName': 'Child',
    'CategoryKey': 'Main:Child',
    'PolicyName': 'Full',
    'Class': 'Both',
    'NameSpace': 'Test.Main',
    'Supported': 'Win - At least Windows 11',
    'DisplayName': 'Full "policy"',
    'ExplainText': 'First line\n\nSecond line',
    'KeyPath': KEYS,
    'ValueName': 'Main',
    'Elements': [
        {
            'Type': 'Boolean',
            'ValueName': 'Flag',
            'TrueType': 'String',
            'TrueValue': 'on',
            'TrueList': [
                {
                    'ValueName': 'Extra',
                    'KeyPath': KEYS,
                    'ValueType': 'Decimal',
                    'Data': '5',
                }
            ],
            'FalseType': 'Delete',
            'KeyPath': KEYS,
        },
        {
            'Type': 'Enum',
            'ValueName': 'Mode',
            'Items': [
                {'DisplayName': 'Fast', 'ValueType': 'Decimal', 'Data': '2'}
            ],
            'Required': True,
        },
        {
            'Type': 'Decimal',
            'ValueName': 'Size',
            'MinValue': '0',
            'MaxValue': '50',
        },
        {'Type': 'EnabledValue', 'ValueType': 'Decimal', 'Data': '1'},
        {'Type': 'DisabledValue', 'ValueType': 'Delete'},
    ],
}
FLAG_ROW = r"""
      { "Type": "Boolean", "ValueName": "Flag", "TrueType": "String", "TrueValue": "on", "TrueList": [
          { "ValueName": "Extra", "KeyPath": ["HKLM\\Software\\Test", "HKCU\\Software\\Test"], "ValueType": "Decimal", "Data": "5" }
        ], "FalseType": "Delete", "KeyPath": [
          "HKLM\\Software\\Test",
          "HKCU\\Software\\Test"
        ]
      },
"""


class AdmxParserTest(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.templates = self.root / 'templates'
        (self.templates / 'en-US').mkdir(parents=True)
        for name, text, encoding in (
            ('Base.admx', BASE, 'utf-8'),
            ('Main.admx', MAIN, 'utf-16'),
            ('en-US/Main.adml', STRINGS, 'utf-8'),
            # not supported by expat, has to be skipped
            (
                'Broken.admx',
                '<?xml version="1.0" encoding="gb2312"?><a/>',
                'utf-8',
            ),
        ):
            (self.templates / name).write_text(text, encoding=encoding)

    def parser(self, **options):
        return admx_parser.AdmxParser(
            definitions_path=self.templates, **options
        )

    def names(self, **options):
        return [p['PolicyName'] for p in self.parser(**options).parse()]

    def main(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(
            output
        ):
            admx_parser.main(['-d', str(self.templates), *map(str, args)])

    def test_policy(self):
        self.assertEqual(self.parser(policy_filter='full').parse(), [FULL])

    def test_filters(self):
        self.assertEqual(self.names(), ['Other', 'Full', 'Bare'])
        self.assertIn('Old', self.names(include_obsolete=True))
        self.assertEqual(
            self.names(ignored_admx=['base.admx']), ['Full', 'Bare']
        )
        self.assertEqual(self.names(class_filter=['User']), ['Bare'])

    def test_category_path(self):
        parser = self.parser(ignored_admx=['Base'])
        child = parser.parse_categories()['categories']['Main:Child']
        self.assertEqual(
            [entry['key'] for entry in child['path']],
            ['Base:Root', 'Main:Child'],
        )

    def test_supported(self):
        self.assertEqual(
            self.parser(ignored_admx=['Base']).parse_supported(),
            [
                'Both - Base meaning (Base.admx)',
                'Both - Main meaning (Main.admx)',
                'Unknown',
                'Win - At least Windows 11',
            ],
        )

    def test_exports(self):
        out = self.root / 'out'
        paths = [out / name for name in ('p.json', 'c.json', 's.txt')]
        policies, categories, supported = paths
        outputs = ['--output', policies, '--categories-output', categories]
        self.main(*outputs, '--supported-output', supported)
        self.assertEqual(sorted(out.iterdir()), sorted(paths))
        text = policies.read_text(encoding='utf-8')
        self.assertIn(FLAG_ROW, text)
        self.assertEqual(json.loads(text), self.parser().parse())

        with self.assertRaises(SystemExit):
            self.main(*outputs, '--compress', '--supported-output', policies)
        locked = mock.patch.object(Path, 'replace', side_effect=OSError)
        with locked, self.assertRaises(SystemExit):
            self.main(*outputs, '--compress')
        self.assertEqual(sorted(out.iterdir()), sorted(paths))
        self.assertEqual(policies.read_text(encoding='utf-8'), text)


if __name__ == '__main__':
    unittest.main()
