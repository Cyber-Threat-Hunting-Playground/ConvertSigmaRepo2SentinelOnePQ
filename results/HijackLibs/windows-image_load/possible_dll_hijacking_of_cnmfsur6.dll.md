```sql
// Translated content (automatically translated on 07-12-2026 06:52:46):
event.type="Module Load" and (endpoint.os="windows" and (module.path contains "\\cnmfsur6.dll" and (not (module.path contains "c:\\program files\\Canon\\Canon MF Network Scan Utility\\" or module.path contains "c:\\program files (x86)\\Canon\\Canon MF Network Scan Utility\\"))))
```


# Original Sigma Rule:
```yaml
title: Possible DLL Hijacking of cnmfsur6.dll
id: 6945621b-8015-48a3-6363-5b9ff8520615
status: experimental
description: Detects possible DLL hijacking of cnmfsur6.dll by looking for suspicious image loads, loading this DLL from unexpected locations.
references:
    - https://hijacklibs.net/entries/3rd_party/canon/cnmfsur6.html
author: "Jose Enrique Hernandez"
date: 2026-12-04
tags:
    - attack.defense_evasion
    - attack.T1574.001
logsource:
    product: windows
    category: image_load
detection:
    selection:
        ImageLoaded: '*\cnmfsur6.dll'
    filter:
        ImageLoaded:
            - 'c:\program files\Canon\Canon MF Network Scan Utility\\*'
            - 'c:\program files (x86)\Canon\Canon MF Network Scan Utility\\*'

    condition: selection and not filter
falsepositives:
    - False positives are likely. This rule is more suitable for hunting than for generating detections.

```
