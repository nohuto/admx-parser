# Windows ADMX Parser

This tool scans a Windows PolicyDefinitions directory (ADMX/ADML) and exports every policy definition into a structured JSON or YAML file. This was made for being able to quickly search for any string in LGPE to see the data/value/key/description. I personally used it in the [win-config](https://github.com/nohuto/win-config) project for several options. This small parser project was inspired by the [WindowsAdmxParser](https://github.com/innovatodev/WindowsAdmxParser) powershell module. However, since it's not entirely correct (sometimes `KeyName` is displayed instead of `ValueName`), the class is not inserted directly into `KeyPath` and `KeyNames` is not inserted directly into `KeyPath`.

## Features

- Automatically detects language folders, or use `--language` to use specific ones
- Supports ignoring specific ADMX files, filtering by policy class (`Machine`/`User`), category name, or free-text policy search
- Generates pretty JSON (or YAML) by default, `--compress` only affects JSON exports
- Moves the `Class` directly into the `KeyPath` (`HKLM`, `HKCU` or both), the key and `ValueName` stay exactly as the ADMX defines them
- Every value carries its ADMX type in `ValueType` (`Decimal`, `LongDecimal`, `String`, `Delete`), so a `REG_SZ` of digits isn't mistaken for a `REG_DWORD`
- Keeps the element attributes a write needs (list `Additive`, `ExplicitValue`, `ValuePrefix`, `Expandable`, decimal `MinValue`/`MaxValue`/`StoreAsText`, text `MaxLength`, ...)
- Resolves categories through each ADMX's namespace prefixes and keys them per file (`<File>:<Name>`), so equal category names in different files don't collide
- Adds meaning for `Supported` keys ([`supported.txt`](https://github.com/nohuto/admx-parser/blob/main/assets/supported.txt))

## Requirements

- Python 3.8+
- `pip install pyyaml` for YAML output

## Usage

```powershell
python admx-parser.py [FLAGS]
```

### CLI Flags

| Flag | Description | Default |
| --- | --- | --- |
| `-d, --definitions PATH` | PolicyDefinitions directory | `C:\Windows\PolicyDefinitions` |
| `-l, --language LANG` | Include a language folder (repeatable) | Auto-detected + `en-US` |
| `-i, --ignore NAME` | Ignore an ADMX base name (repeatable), its categories stay if other files place policies under them | None |
| `--class {Machine,User}` | Restrict to policy class (repeatable) | All |
| `--category TEXT` | Filter by category substring | None |
| `--policy TEXT` | Filter by policy/display name substring | None |
| `--include-obsolete` | Include obsolete/deprecated policies | Off |
| `--format {json,yaml}` | Output format | `json` |
| `--compress` | Minified JSON (ignored for YAML) | Pretty |
| `--output PATH` | Custom destination file | `policies.json`/`policies.yaml` (in current dir) |
| `--categories-output PATH` | Custom destination for category metadata JSON (I use it for my website/app, if not trying to create a GUI using policies.json then this has no actual use) | `policyCategories.json` next to output |
| `-h, --help` | Shows flags from above | - |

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

# The published assets (Windows 11 25H2 V3.0 templates, en-US, without Internet Explorer and without GroupPolicyPreferencesLogging, whose policies grouppolicypreferences also defines)
python admx-parser.py -d W11-25H2-V3-PolicyDefinitions -l en-US --include-obsolete --ignore inetres --ignore GroupPolicyPreferencesLogging --output assets/policies.json --categories-output assets/policyCategories.json
python admx-parser.py -d W11-25H2-V3-PolicyDefinitions -l en-US --include-obsolete --ignore inetres --ignore GroupPolicyPreferencesLogging --format yaml --output assets/policies.yaml
```

## Output Structure

> [assets\policies.json](https://github.com/nohuto/admx-parser/blob/main/assets/policies.json)  
> [assets\policyCategories.json](https://github.com/nohuto/admx-parser/blob/main/assets/policyCategories.json)  
> [assets\policies.yaml](https://github.com/nohuto/admx-parser/blob/main/assets/policies.yaml)

- `KeyPath` and `ValueName` are the policy's `key` and `valueName` (`""` is the key's default value), an element or list item that writes elsewhere has its own `KeyPath`
- `EnabledValue`, `DisabledValue`, `EnabledList`, `DisabledList`, enum items and their `ValueList` carry `ValueType` and `Data` (no `Data` for `Delete`)
- `Boolean` carries `TrueType`/`TrueValue` and `FalseType`/`FalseValue` (decimal `1` and `0` when the ADMX gives none), plus `TrueList`/`FalseList`
- `CategoryKey` is the key of the policy's category in `policyCategories.json` (`<File>:<Name>`), each category has its `parent` key and the `path` from the root. A category no ADMX defines gets an entry with `"missing": true`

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
