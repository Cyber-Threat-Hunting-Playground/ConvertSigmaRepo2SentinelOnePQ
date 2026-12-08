```sql
// Translated content (automatically translated on 08-12-2026 09:01:04):
event.type="Process Creation" and (endpoint.os="linux" and ((tgt.process.cmdline contains "/bin/bash -c " or tgt.process.cmdline contains "/bin/sh -c " or tgt.process.cmdline contains "bash -c " or tgt.process.cmdline contains "sh -c ") and ((tgt.process.cmdline contains "| \"/bin/bash" or tgt.process.cmdline contains "| \"/bin/sh" or tgt.process.cmdline contains "| /bin/bash" or tgt.process.cmdline contains "| /bin/sh" or tgt.process.cmdline contains "| bash " or tgt.process.cmdline contains "| sh " or tgt.process.cmdline contains "|\"/bin/bash" or tgt.process.cmdline contains "|\"/bin/sh" or tgt.process.cmdline contains "|/bin/bash" or tgt.process.cmdline contains "|/bin/sh" or tgt.process.cmdline contains "|bash " or tgt.process.cmdline contains "|sh ") or (tgt.process.cmdline contains " |sh" or tgt.process.cmdline contains "| bash" or tgt.process.cmdline contains "| bash\"" or tgt.process.cmdline contains "| sh" or tgt.process.cmdline contains "| sh\"" or tgt.process.cmdline contains "|bash" or tgt.process.cmdline contains "|bash\"" or tgt.process.cmdline contains "|sh\""))))
```


# Original Sigma Rule:
```yaml
title: Linux Shell Pipe to Shell
id: 880973f3-9708-491c-a77b-2a35a1921158
status: test
description: Detects suspicious process command line that starts with a shell that executes something and finally gets piped into another shell
references:
    - Internal Research
author: Florian Roth (Nextron Systems)
date: 2022-03-14
modified: 2026-12-01
tags:
    - attack.stealth
    - attack.t1140
logsource:
    product: linux
    category: process_creation
detection:
    selection:
        CommandLine|startswith:
            - '/bin/bash -c '
            - '/bin/sh -c '
            - 'bash -c '
            - 'sh -c '
    selection_exec:
        - CommandLine|contains:
              - '| "/bin/bash'
              - '| "/bin/sh'
              - '| /bin/bash'
              - '| /bin/sh'
              - '| bash '
              - '| sh '
              - '|"/bin/bash'
              - '|"/bin/sh'
              - '|/bin/bash'
              - '|/bin/sh'
              - '|bash '
              - '|sh '
        - CommandLine|endswith:
              - ' |sh'
              - '| bash'
              - '| bash"'
              - '| sh'
              - '| sh"'
              - '|bash'
              - '|bash"'
              - '|sh"'
    condition: all of selection*
falsepositives:
    - Legitimate software that uses these patterns
level: medium
```
