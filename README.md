# Windows ADMX Parser

This tool scans a Windows PolicyDefinitions directory (ADMX/ADML) and exports every policy definition into a structured JSON or YAML file. This was made for being able to quickly search for any string in LGPE to see the data/value/key/description. I personally used it in the [win-config](https://github.com/nohuto/win-config) project for several options. This small parser project was inspired by the [WindowsAdmxParser](https://github.com/innovatodev/WindowsAdmxParser) powershell module. However, since it's not entirely correct (sometimes `KeyName` is displayed instead of `ValueName`), the class is not inserted directly into `KeyPath` and `KeyNames` is not inserted directly into `KeyPath`.

## Features

- Automatically detects language folders, or use `--language` to use specific ones
- Supports ignoring specific ADMX files, filtering by policy class (`Machine`/`User`/`Both`), category name, or free-text policy search
- Generates pretty JSON (or YAML) by default, `--compress` only affects JSON exports
- Moves the `Class` directly into the `KeyPath` (`HKLM`, `HKCU`, both)
- Every value includes its ADMX type in `ValueType` (`Decimal`, `LongDecimal`, `String`, `Delete`)
- Keeps the element attributes a write needs (list `Additive`, `ExplicitValue`, `ValuePrefix`, `Expandable`, decimal `MinValue`/`MaxValue`/`StoreAsText`, text `MaxLength`, ...)
- Adds meaning for `Supported` keys ([`supported.txt`](https://github.com/nohuto/admx-parser/blob/main/assets/supported.txt))

## Requirements

- Python 3.8+
- `pip install pyyaml` for YAML output

## Formatting

Install Ruff in a virtual environment with `python -m pip install -r requirements-dev.txt`.
Run `python -m ruff format admx-parser.py` to format the parser or
`python -m ruff format --check admx-parser.py` to check it without editing.

## Usage

```powershell
python admx-parser.py [FLAGS]
```

### CLI Flags

| Flag | Description | Default |
| --- | --- | --- |
| `-d, --definitions PATH` | PolicyDefinitions directory | `C:\Windows\PolicyDefinitions` |
| `-l, --language LANG` | Look up strings in the listed folders in order (repeatable). Explicit folders replace auto-discovery. | Sorted folders, then `en-US` |
| `-i, --ignore NAME` | Skip policies from a file by name with or without `.admx` (repeatable). Other files can still use its categories. | None |
| `--class {Machine,User,Both}` | Match an exact ADMX class (repeatable). Include `Both` explicitly when needed. | All |
| `--category TEXT` | Filter by internal category name substring | None |
| `--policy TEXT` | Filter by policy/display name substring | None |
| `--include-obsolete` | Include policies explicitly marked deprecated, obsolete or unsupported in the English explanation | Off |
| `--format {json,yaml}` | Output format | `json` |
| `--compress` | Minified JSON (ignored for YAML) | Pretty |
| `--output PATH` | Custom destination file | `policies.json`/`policies.yaml` (in current dir) |
| `--categories-output PATH` | Custom destination for category metadata JSON (I use it for my website/app, if not trying to create a GUI using policies.json then this has no actual use) | `policyCategories.json` next to output |
| `-h, --help` | Shows flags from above | - |

The two outputs must be distinct files. The parser stages both before replacing either and attempts to restore the previous policy file if the category replacement fails.

The default obsolete filter uses policy-level statements in the `en-US` resources regardless of the output language. It keeps policies when no such statement is available. The [ADMX schema](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpreg/81a89003-5121-4216-b788-fde8daa71c78) supplies decimal bounds of 0 and 9999 when omitted. If an imported category is unavailable, its key starts with `?` followed by the missing namespace or prefix.

### Examples

```powershell
# Default (pretty JSON)
python admx-parser.py

# YAML output, ignore inetres and WindowsUpdate ADMX files
python admx-parser.py --format yaml --ignore inetres --ignore WindowsUpdate

# Machine only policies under the Edge category, compressed JSON
python admx-parser.py --class Machine --category Edge --compress

# All policies + category JSON
python admx-parser.py --include-obsolete --output assets/policies.json --categories-output assets/policyCategories.json

# W11 25H2 V3.0 templates example
python admx-parser.py -d W11-25H2-V3-PolicyDefinitions -l en-US --include-obsolete --ignore inetres --ignore GroupPolicyPreferencesLogging --output assets/policies.json --categories-output assets/policyCategories.json
python admx-parser.py -d W11-25H2-V3-PolicyDefinitions -l en-US --include-obsolete --ignore inetres --ignore GroupPolicyPreferencesLogging --format yaml --output assets/policies.yaml
```

## Output Structure

The examples use [Microsoft's Windows 11 25H2 V3.0 templates](https://www.microsoft.com/en-us/download/details.aspx?id=108542). The same support ID can have different meanings in different namespaces. For example, `Windows_6_3ToVista` in Windows.admx describes client versions only, while VolumeEncryption.admx includes server versions.

- [assets\policies.json](https://github.com/nohuto/admx-parser/blob/main/assets/policies.json)  
- [assets\policyCategories.json](https://github.com/nohuto/admx-parser/blob/main/assets/policyCategories.json)  
- [assets\policies.yaml](https://github.com/nohuto/admx-parser/blob/main/assets/policies.yaml)

```json
{
  "File": "AppPrivacy.admx",
  "CategoryName": "AppPrivacy",
  "CategoryKey": "AppPrivacy:AppPrivacy",
  "PolicyName": "LetAppsAccessAccountInfo",
  "Class": "Machine",
  "NameSpace": "Microsoft.Policies.AppPrivacy",
  "Supported": "Windows_10_0 - At least Windows Server 2016, Windows 10",
  "DisplayName": "Let Windows apps access account information",
  "ExplainText": "This policy setting specifies whether Windows apps can access account information.\n\nIf you enable this policy setting, Windows apps can access account information.",
  "KeyPath": [
    "HKLM\\Software\\Policies\\Microsoft\\Windows\\AppPrivacy"
  ],
  "Elements": [
    { "Type": "Enum", "ValueName": "LetAppsAccessAccountInfo", "Items": [
        { "DisplayName": "User is in control", "ValueType": "Decimal", "Data": "0" },
        { "DisplayName": "Force Allow", "ValueType": "Decimal", "Data": "1" },
        { "DisplayName": "Force Deny", "ValueType": "Decimal", "Data": "2" }
      ]
    }
  ]
},
```

```yaml
- File: AppPrivacy.admx
  CategoryName: AppPrivacy
  CategoryKey: AppPrivacy:AppPrivacy
  PolicyName: LetAppsAccessAccountInfo
  Class: Machine
  NameSpace: Microsoft.Policies.AppPrivacy
  Supported: Windows_10_0 - At least Windows Server 2016, Windows 10
  DisplayName: Let Windows apps access account information
  ExplainText: |-
    This policy setting specifies whether Windows apps can access account information.

    If you enable this policy setting, Windows apps can access account information.
  KeyPath:
  - HKLM\Software\Policies\Microsoft\Windows\AppPrivacy
  Elements:
  - Type: Enum
    ValueName: LetAppsAccessAccountInfo
    Items:
    - DisplayName: User is in control
      ValueType: Decimal
      Data: '0'
    - DisplayName: Force Allow
      ValueType: Decimal
      Data: '1'
    - DisplayName: Force Deny
      ValueType: Decimal
      Data: '2'
```
