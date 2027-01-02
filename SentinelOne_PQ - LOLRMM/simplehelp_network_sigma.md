```sql
// Translated content (automatically translated on 02-01-2027 03:58:15):
(event.category in ("dns","url","ip")) and (endpoint.os="windows" and ((url.address contains ".simple-help.com" or url.address contains ".simple-help.com." or url.address="simple-help.com" or url.address="simple-help.com." or url.address contains ".dronemaker.org" or url.address contains ".dronemaker.org." or url.address contains ".microuptime.com" or url.address contains ".microuptime.com." or url.address contains ".telesupportgroup.com" or url.address contains ".telesupportgroup.com." or url.address="dronemaker.org" or url.address="dronemaker.org." or url.address="microuptime.com" or url.address="microuptime.com." or url.address="telesupportgroup.com" or url.address="telesupportgroup.com.") or (event.dns.request contains ".simple-help.com" or event.dns.request contains ".simple-help.com." or event.dns.request="simple-help.com" or event.dns.request="simple-help.com." or event.dns.request contains ".dronemaker.org" or event.dns.request contains ".dronemaker.org." or event.dns.request contains ".microuptime.com" or event.dns.request contains ".microuptime.com." or event.dns.request contains ".telesupportgroup.com" or event.dns.request contains ".telesupportgroup.com." or event.dns.request="dronemaker.org" or event.dns.request="dronemaker.org." or event.dns.request="microuptime.com" or event.dns.request="microuptime.com." or event.dns.request="telesupportgroup.com" or event.dns.request="telesupportgroup.com.")))
```


# Original Sigma Rule:
```yaml
title: Potential SimpleHelp RMM Tool Network Activity
id: 5664ef88-4683-4f3c-9147-506eb5416d5e
status: experimental
description: |
    Detects potential network activity of SimpleHelp RMM tool
references:
    - https://github.com/magicsword-io/LOLRMM
author: LOLRMM Project
date: 2025-12-01
modified: 2026-12-31
tags:
    - attack.command-and-control
    - attack.t1219
logsource:
    product: windows
    category: network_connection
detection:
    selection:
        DestinationHostname:
            - '*.simple-help.com'
            - '*.simple-help.com.'
            - 'simple-help.com'
            - 'simple-help.com.'
            - '*.dronemaker.org'
            - '*.dronemaker.org.'
            - '*.microuptime.com'
            - '*.microuptime.com.'
            - '*.telesupportgroup.com'
            - '*.telesupportgroup.com.'
            - 'dronemaker.org'
            - 'dronemaker.org.'
            - 'microuptime.com'
            - 'microuptime.com.'
            - 'telesupportgroup.com'
            - 'telesupportgroup.com.'
    condition: selection
falsepositives:
    - Legitimate use of SimpleHelp
level: medium
```
