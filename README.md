# Windows ADMX Parser

Scans a Windows PolicyDefinitions directory (ADMX/ADML) and exports every policy definition into a structured JSON or YAML file, I personally used it in the [win-config](https://github.com/nohuto/win-config) project for several options. 

This small parser was inspired by the [WindowsAdmxParser](https://github.com/innovatodev/WindowsAdmxParser) powershell module, however, since it's not entirely correct (sometimes `KeyName` is displayed instead of `ValueName`), the class isnt inserted directly into `KeyPath` and `KeyNames` isnt inserted directly into `KeyPath`.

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

## Usage

```powershell
python src/admx_parser.py [FLAGS]
```

### CLI Flags

| Flag | Description | Default |
| --- | --- | --- |
| `-d, --definitions PATH` | PolicyDefinitions directory | `C:\Windows\PolicyDefinitions` |
| `-l, --language LANG` | Look up strings in the listed folders in order (repeatable) | Sorted folders, then `en-US` |
| `-i, --ignore NAME` | Skip policies from a file by name with or without `.admx` (repeatable) | None |
| `--class {Machine,User,Both}` | Match an exact ADMX class (repeatable), include `Both` explicitly when needed | All |
| `--category TEXT` | Filter by internal category name substring | None |
| `--policy TEXT` | Filter by policy/display name substring | None |
| `--include-obsolete` | Include policies explicitly marked deprecated, obsolete or unsupported in the English explanation | Off |
| `--format {json,yaml}` | Output format | `json` |
| `--compress` | Minified JSON (ignored for YAML) | Pretty |
| `--output PATH` | Destination file | `policies.json`/`policies.yaml` (in current dir) |
| `--categories-output PATH` | Destination for category metadata JSON (I use it for my website/app, if not trying to create a GUI using policies.json then this has no actual use) | `policyCategories.json` next to output |
| `--supported-output PATH` | Destination for the meanings of all `Supported` IDs in the templates, filters and `--ignore` don't apply | - |
| `-h, --help` | Shows flags from above | - |

### Examples

```powershell
# Default (pretty JSON)
python src/admx_parser.py

# YAML output, ignore inetres and WindowsUpdate ADMX files
python src/admx_parser.py --format yaml --ignore inetres --ignore WindowsUpdate

# Machine only policies under the Edge category, compressed JSON
python src/admx_parser.py --class Machine --category Edge --compress

# All policies + category JSON
python src/admx_parser.py --include-obsolete --output assets/policies.json --categories-output assets/policyCategories.json

# W11 26H2 templates example
python src/admx_parser.py -d W11-26H2-PolicyDefinitions -l en-US --include-obsolete --ignore inetres --ignore GroupPolicyPreferencesLogging --output assets/policies.json --categories-output assets/policyCategories.json --supported-output assets/supported.txt
python src/admx_parser.py -d W11-26H2-PolicyDefinitions -l en-US --include-obsolete --ignore inetres --ignore GroupPolicyPreferencesLogging --format yaml --output assets/policies.yaml
```

## Output Structure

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
  ExplainText: 'This policy setting specifies whether Windows apps can access account
    information.


    If you enable this policy setting, Windows apps can access account information.'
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
