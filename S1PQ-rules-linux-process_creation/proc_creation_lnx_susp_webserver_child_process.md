```sql
// Translated content (automatically translated on 22-12-2026 04:52:15):
event.type="Process Creation" and (endpoint.os="linux" and (((src.process.image.path contains "/apache" or src.process.image.path contains "/apache2" or src.process.image.path contains "/caddy" or src.process.image.path contains "/frankenphp" or src.process.image.path contains "/gunicorn" or src.process.image.path contains "/httpd" or src.process.image.path contains "/lighttpd" or src.process.image.path contains "/nginx" or src.process.image.path contains "/node" or src.process.image.path contains "/nodejs" or src.process.image.path contains "/passenger" or src.process.image.path contains "/php" or src.process.image.path contains "/php-cgi" or src.process.image.path contains "/php-fpm" or src.process.image.path contains "/bin/rr" or src.process.image.path contains "/tomcat" or src.process.image.path contains "/unicorn" or src.process.image.path contains "/unit" or src.process.image.path contains "/uwsgi") or (src.process.image.path contains "/java" and (src.process.cmdline contains "tomcat" or src.process.cmdline contains "websphere"))) and (((tgt.process.image.path contains "/ash" or tgt.process.image.path contains "/bash" or tgt.process.image.path contains "/busybox" or tgt.process.image.path contains "/csh" or tgt.process.image.path contains "/dash" or tgt.process.image.path contains "/ksh" or tgt.process.image.path contains "/sh" or tgt.process.image.path contains "/tcsh" or tgt.process.image.path contains "/zsh") and (tgt.process.cmdline contains "-c id" or tgt.process.cmdline contains "-c \"id" or tgt.process.cmdline contains ";id" or tgt.process.cmdline contains "cat /etc/" or tgt.process.cmdline contains "crontab" or tgt.process.cmdline contains "curl " or tgt.process.cmdline contains "hostname" or tgt.process.cmdline contains "id;" or tgt.process.cmdline contains "id\"" or tgt.process.cmdline contains "ifconfig" or tgt.process.cmdline contains "iptables" or tgt.process.cmdline contains "perl" or tgt.process.cmdline contains "python" or tgt.process.cmdline contains "ruby" or tgt.process.cmdline contains "uname" or tgt.process.cmdline contains "wget " or tgt.process.cmdline contains "whoami")) or ((tgt.process.image.path contains "/bin/cat" or tgt.process.image.path contains "/bin/crontab" or tgt.process.image.path contains "/uname" or tgt.process.image.path contains "/curl" or tgt.process.image.path contains "/hostname" or tgt.process.image.path contains "/ifconfig" or tgt.process.image.path contains "/ip" or tgt.process.image.path contains "/iptables" or tgt.process.image.path contains "/netstat" or tgt.process.image.path contains "/pwd" or tgt.process.image.path contains "/route" or tgt.process.image.path contains "/wget" or tgt.process.image.path contains "/whoami" or tgt.process.image.path contains "/perl" or tgt.process.image.path contains "/ruby") or tgt.process.image.path contains "/python")) and (not (src.process.image.path contains "/node" and tgt.process.cmdline contains "ip neigh show"))))
```


# Original Sigma Rule:
```yaml
title: Suspicious Web Server Child Process - Linux
id: 818f7b24-0fba-4c49-a073-8b755573b9c7
status: test
description: |
    Detects suspicious child processes spawned by web server processes.
    This may indicate webshell activity or successful remote code execution (RCE) via exploitation of a public-facing application.
references:
    - https://www.acunetix.com/blog/articles/web-shells-101-using-php-introduction-web-shells-part-2/
    - https://media.defense.gov/2020/Jun/09/2002313081/-1/-1/0/CSI-DETECT-AND-PREVENT-WEB-SHELL-MALWARE-20200422.PDF
    - https://www.huntress.com/blog/php2shell-leaked-critical-php-vulnerabilities
    - https://x.com/luckyhacker43/status/2133214175279096249
author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems)
date: 2021-10-15
modified: 2026-12-19
tags:
    - attack.initial-access
    - attack.persistence
    - attack.t1190
    - attack.t1505.003
logsource:
    product: linux
    category: process_creation
detection:
    selection_parent_general:
        ParentImage|endswith:
            - '/apache'
            - '/apache2'
            - '/caddy'
            - '/frankenphp'
            - '/gunicorn'
            - '/httpd'
            - '/lighttpd'
            - '/nginx'
            - '/node'
            - '/nodejs'
            - '/passenger'
            - '/php'
            - '/php-cgi'
            - '/php-fpm'
            - '/bin/rr'
            - '/tomcat'
            - '/unicorn'
            - '/unit'
            - '/uwsgi'
    selection_parent_tomcat_websphere:
        ParentImage|endswith: '/java'
        ParentCommandLine|contains:
            - 'tomcat'
            - 'websphere'
    selection_child_shell:
        Image|endswith:
            - '/ash'
            - '/bash'
            - '/busybox'
            - '/csh'
            - '/dash'
            - '/ksh'
            - '/sh'
            - '/tcsh'
            - '/zsh'
        CommandLine|contains:
            - '-c id'
            - '-c "id'
            - ';id'
            - 'cat /etc/'
            - 'crontab'
            - 'curl '
            - 'hostname'
            - 'id;'
            - 'id"'
            - 'ifconfig'
            - 'iptables'
            - 'perl'
            - 'python'
            - 'ruby'
            - 'uname'
            - 'wget '
            - 'whoami'
    selection_child_processes:
        - Image|endswith:
              - '/bin/cat'
              - '/bin/crontab'
              - '/uname'
              - '/curl'
              - '/hostname'
              - '/ifconfig'
              - '/ip'
              - '/iptables'
              - '/netstat'
              - '/pwd'
              - '/route'
              - '/wget'
              - '/whoami'
              - '/perl'
              - '/ruby'
        - Image|contains: '/python'
    filter_optional_ip_neigh:
        ParentImage|endswith: '/node'
        CommandLine|contains: 'ip neigh show'
    condition: 1 of selection_parent_* and 1 of selection_child_* and not 1 of filter_optional_*
falsepositives:
    - Web applications that invoke Linux command line tools
level: high
```
