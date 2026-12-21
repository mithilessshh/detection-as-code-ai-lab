# AI Red-Team & False-Positive Stress-Test Report

*Generated: **2026-12-21 14:46 UTC** | Model: `gemini-3.5-flash-lite` | Every AI-generated synthetic log below is executed live against the Sigma rule evaluator.*

---
## Suspicious Linux Binary Execution from Temporary or Shared Memory Paths (`linux_tmp_or_shm_execution.yml`)
- **Platform:** `linux` | **Severity:** `MEDIUM` | **MITRE:** `T1036.005`, `T1059.004`
- **Deterministic Unit Tests:** **7/7 passed**

**Compiled Microsoft Defender XDR / Sentinel KQL:**
```kql
DeviceProcessEvents
| where ((FolderPath startswith "/tmp/" or FolderPath startswith "/dev/shm/" or FolderPath startswith "/var/tmp/" or FolderPath startswith "/run/user/" or FolderPath startswith "/dev/mqueue/") or ((FolderPath endswith "/python" or FolderPath endswith "/python3" or FolderPath endswith "/perl" or FolderPath endswith "/bash" or FolderPath endswith "/sh" or FolderPath endswith "/ruby") and (ProcessCommandLine contains "/tmp/" or ProcessCommandLine contains "/dev/shm/" or ProcessCommandLine contains "/var/tmp/" or ProcessCommandLine contains "/run/user/" or ProcessCommandLine contains "/dev/mqueue/"))) and (not(((InitiatingProcessFolderPath endswith "/apt" or InitiatingProcessFolderPath endswith "/apt-get" or InitiatingProcessFolderPath endswith "/dpkg" or InitiatingProcessFolderPath endswith "/yum" or InitiatingProcessFolderPath endswith "/dnf" or InitiatingProcessFolderPath endswith "/pip" or InitiatingProcessFolderPath endswith "/pip3") or (FolderPath contains "/tmp/go-build" or FolderPath contains "/tmp/pip-build" or FolderPath contains "/tmp/pytest-") or ProcessCommandLine contains "/.ansible-tmp-" or (FolderPath contains "/tmp/jna-" and FolderPath endswith ".so"))))
```
**Compiled Splunk SPL:**
```spl
Image IN ("/tmp/*", "/dev/shm/*", "/var/tmp/*", "/run/user/*", "/dev/mqueue/*") OR (Image IN ("*/python", "*/python3", "*/perl", "*/bash", "*/sh", "*/ruby") CommandLine IN ("*/tmp/*", "*/dev/shm/*", "*/var/tmp/*", "*/run/user/*", "*/dev/mqueue/*")) NOT (ParentImage IN ("*/apt", "*/apt-get", "*/dpkg", "*/yum", "*/dnf", "*/pip", "*/pip3") OR Image IN ("*/tmp/go-build*", "*/tmp/pip-build*", "*/tmp/pytest-*") OR CommandLine="*/.ansible-tmp-*" OR (Image="*/tmp/jna-*" Image="*.so"))
```
### AI Stress-Test Scorecard: **65/100**
> **Blind-Spot Summary:** The detection rule heavily relies on hardcoded string matches for known temporary directories and standard script interpreter names, creating blind spots for relative path execution, renamed binaries, and unmonitored world-writable shared directories.

#### 1. Adversarial Evasion Tests (Live Execution)
| Scenario | CommandLine / Image | Evaluator Result | Rationale |
| :--- | :--- | :--- | :--- |
| Executing a payload from an unmonitored world-writable shared directory such as /var/mail or /dev/pts that is not explicitly in the startswith array. | `Image: /var/mail/payload ; Cmd: /var/mail/payload --connect` | **BYPASSED (FN Risk)** | The rule relies on a hardcoded list of ephemeral paths (/tmp/, /dev/shm/, etc.) and completely misses execution out of other common shared locations like /var/mail or /var/lock. |
| Executing a renamed script interpreter directly from /tmp without matching the hardcoded interpreter names. | `Image: /tmp/custom_interp ; Cmd: /tmp/custom_interp script.py` | CAUGHT | The interpreter path matching requires both an interpreter ending in specific names (python, bash, etc.) AND the command line to contain a temp path, but a custom-named binary executing directly from /tmp is only checked by selection_exec_dir, which fails if the attacker renames the interpreter to something unrecognized. |
| Using relative dot-slash path notation combined with working directory changes to execute out of /tmp without literal absolute strings in the command line or image. | `Image: /bin/sh ; Cmd: sh ./payload.sh` | **BYPASSED (FN Risk)** | By changing the current working directory to /tmp and executing using a relative path, neither the Image path nor the CommandLine contains the literal strings '/tmp/' or other prohibited prefixes, bypassing both selection mechanisms. |

#### 2. Noisy Enterprise Benign Tests (Live Execution)
| Scenario | CommandLine / Image | Evaluator Result | Rationale |
| :--- | :--- | :--- | :--- |
| Jenkins CI/CD build agent executing a shell script directly out of its temporary workspace located in /tmp. | `Image: /usr/bin/bash ; Cmd: /usr/bin/bash /tmp/jenkins-workspace-9821/build.sh` | **FALSE POSITIVE HIT** | CI/CD runners frequently execute temporary build scripts from /tmp, which match the selection criteria but are entirely benign administrative tasks. |
| A python-based system monitoring daemon executing an update script from /dev/shm for speed optimization. | `Image: /usr/bin/python3 ; Cmd: python3 /dev/shm/metrics_collector.py` | **FALSE POSITIVE HIT** | High-performance applications sometimes store dynamic worker scripts in /dev/shm, triggering the interpreter detection condition. |
| An administrator executing an interactive perl maintenance script staged temporarily in /var/tmp. | `Image: /usr/bin/perl ; Cmd: perl /var/tmp/db_cleanup.pl --force` | **FALSE POSITIVE HIT** | Legitimate administrative tasks often involve staging scripts in /var/tmp and executing them using standard interpreters. |

#### 3. Concrete Tuning & Hardening Recommendations
- Incorporate common CI/CD runner parent images and user accounts (such as jenkins, gitlab-runner) into the exclusion filters to mitigate false positives.
- Expand the path checks to account for relative path execution variations by normalizing paths or monitoring working directory changes.
- Add broader environment variable checks or execution integrity flags to capture renamed or packed interpreters executing from temp directories.

---
## Microsoft Defender Tampering or Windows Event Log Clearing (`win_defense_evasion_defender_wevtutil.yml`)
- **Platform:** `windows` | **Severity:** `HIGH` | **MITRE:** `T1070.001`, `T1562.001`
- **Deterministic Unit Tests:** **6/6 passed**

**Compiled Microsoft Defender XDR / Sentinel KQL:**
```kql
DeviceProcessEvents
| where (((ProcessCommandLine contains "Set-MpPreference" or ProcessCommandLine contains "Add-MpPreference") and (ProcessCommandLine contains "DisableRealtimeMonitoring" or ProcessCommandLine contains "DisableBehaviorMonitoring" or ProcessCommandLine contains "DisableIOAVProtection" or ProcessCommandLine contains "DisableScriptScanning" or ProcessCommandLine contains "ExclusionPath")) or (FolderPath endswith "\\wevtutil.exe" and (ProcessCommandLine contains " cl " or ProcessCommandLine contains " clear-log ")) or ((FolderPath endswith "\\powershell.exe" or FolderPath endswith "\\pwsh.exe") and (ProcessCommandLine contains "Clear-EventLog" or ProcessCommandLine contains "Remove-EventLog"))) and (not((InitiatingProcessFolderPath endswith "\\IntuneManagementExtension.exe" or InitiatingProcessFolderPath endswith "\\CcmExec.exe")))
```
**Compiled Splunk SPL:**
```spl
(CommandLine IN ("*Set-MpPreference*", "*Add-MpPreference*") CommandLine IN ("*DisableRealtimeMonitoring*", "*DisableBehaviorMonitoring*", "*DisableIOAVProtection*", "*DisableScriptScanning*", "*ExclusionPath*")) OR (Image="*\\wevtutil.exe" CommandLine IN ("* cl *", "* clear-log *")) OR (Image IN ("*\\powershell.exe", "*\\pwsh.exe") CommandLine IN ("*Clear-EventLog*", "*Remove-EventLog*")) NOT (ParentImage IN ("*\\IntuneManagementExtension.exe", "*\\CcmExec.exe"))
```
### AI Stress-Test Scorecard: **55/100**
> **Blind-Spot Summary:** The rule is heavily reliant on literal command-line strings and specific executable paths, leaving blind spots against encoded payloads, WMI/CIM-based tampering, and alternative administrative tooling. Additionally, it lacks coverage for API-based event log clearing via the Windows Event Log APIs.

#### 1. Adversarial Evasion Tests (Live Execution)
| Scenario | CommandLine / Image | Evaluator Result | Rationale |
| :--- | :--- | :--- | :--- |
| PowerShell Defender Tampering via Base64 Encoding | `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ; Cmd: powershell.exe -enc UwBlAHQALQBNAGAAcABQAHIAZQBmAGUAcgBlAG4AYwBlACAA` | **BYPASSED (FN Risk)** | The rule checks for literal strings like 'Set-MpPreference' and 'DisableRealtimeMonitoring'. Encoding the command in Base64 bypasses these raw string matches entirely. |
| wevtutil Log Clearing via Alternative Argument Format | `Image: C:\Windows\System32\wevtutil.exe ; Cmd: wevtutil.exe /c:Security clear-log` | **BYPASSED (FN Risk)** | The rule strictly looks for ' cl ' or ' clear-log ' sub-strings in specific combinations. Reordering arguments or utilizing alternate flag formats can evade the exact command-line pattern. |
| Defender Exclusions Added via CIM/WMI Direct Invocation | `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ; Cmd: powershell.exe -c "Invoke-CimMethod -Namespace root\Microsoft\Window` | **BYPASSED (FN Risk)** | Attackers can interact directly with the WMI/CIM provider to modify Defender preferences, avoiding the use of explicit 'Set-MpPreference' or 'Add-MpPreference' cmdlets. |

#### 2. Noisy Enterprise Benign Tests (Live Execution)
| Scenario | CommandLine / Image | Evaluator Result | Rationale |
| :--- | :--- | :--- | :--- |
| DevOps Build Pipeline Configuring Defender Path Exclusions | `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ; Cmd: powershell.exe -file C:\Scripts\Configure-DevEnvironment.ps1` | CLEAN (No Alert) | A CI/CD runner executing a setup script that internally calls exclusion cmdlets might trigger false positives if script block logging is used or if the command line is partially exposed. |
| Enterprise Backup Tool Clearing Custom Application Logs | `Image: C:\Windows\System32\wevtutil.exe ; Cmd: wevtutil.exe clear-log CustomAppOperationalLog` | **FALSE POSITIVE HIT** | Backup software or administrative automation frequently clears non-security logs via wevtutil, which could trigger alerts if the rule does not scope down to the Security log. |
| IT Administrator Troubleshooting Script Utilizing Clear-EventLog | `Image: C:\Program Files\PowerShell\7\pwsh.exe ; Cmd: pwsh.exe -c "Clear-EventLog -LogName Application"` | **FALSE POSITIVE HIT** | IT support staff routinely clear application or system logs during workstation remediation, generating benign triggers for destructive event log clearing. |

#### 3. Concrete Tuning & Hardening Recommendations
- Incorporate AMSI or Script Block Logging (Event ID 4104) to catch obfuscated and encoded PowerShell attempts that bypass process creation command-line strings.
- Restrict wevtutil alerts to specifically target high-value logs like 'Security' rather than general clear-log arguments to reduce false positives from maintenance tools.
- Expand the parent process exclusion list to include other trusted enterprise management solutions such as SCCM/ConfigMgr, Tanium, and Datadog agents.

---
## Suspicious LSASS Memory Dump Attempt via Command Line (`win_lsass_memory_dump.yml`)
- **Platform:** `windows` | **Severity:** `CRITICAL` | **MITRE:** `T1003.001`
- **Deterministic Unit Tests:** **6/6 passed**

**Compiled Microsoft Defender XDR / Sentinel KQL:**
```kql
DeviceProcessEvents
| where ((ProcessCommandLine contains "lsass" and ProcessCommandLine contains "-ma ") or ((FolderPath endswith "\\rundll32.exe" and ProcessCommandLine contains "comsvcs") and (ProcessCommandLine contains "MiniDump" or ProcessCommandLine contains "#24")) or (ProcessCommandLine contains "lsass" and ProcessCommandLine contains "MiniDump") or (FolderPath endswith "\\createdump.exe" and ProcessCommandLine contains "lsass")) and (not((InitiatingProcessFolderPath endswith "\\WerFault.exe" or InitiatingProcessFolderPath endswith "\\WerFaultSecure.exe")))
```
**Compiled Splunk SPL:**
```spl
(CommandLine="*lsass*" CommandLine="*-ma *") OR (Image="*\\rundll32.exe" CommandLine="*comsvcs*" CommandLine IN ("*MiniDump*", "*#24*")) OR (CommandLine="*lsass*" CommandLine="*MiniDump*") OR (Image="*\\createdump.exe" CommandLine="*lsass*") NOT (ParentImage IN ("*\\WerFault.exe", "*\\WerFaultSecure.exe"))
```
### AI Stress-Test Scorecard: **55/100**
> **Blind-Spot Summary:** The rule heavily relies on specific command-line strings and static file names, leaving significant blind spots for attackers who rename tools, utilize custom API loaders, or execute memory dumping via PowerShell/WMI scripts without literal keywords.

#### 1. Adversarial Evasion Tests (Live Execution)
| Scenario | CommandLine / Image | Evaluator Result | Rationale |
| :--- | :--- | :--- | :--- |
| ProcDump renamed and utilizing alternative flag configuration | `Image: C:\Users\Public\pd64.exe ; Cmd: pd64.exe -r -o lsass.exe C:\Temp\dump.bin` | **BYPASSED (FN Risk)** | The rule strictly checks for '-ma ' and the literal term 'lsass'. Renaming the binary and using alternative flags like '-r' (concurrent thread dump) or omitting the space after '-ma' bypasses the procdump criteria. |
| COMsvcs execution via PowerShell invocation and string concatenation | `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ; Cmd: powershell.exe -c "$e = [string][char]99 + [string][char]111 + [stri` | **BYPASSED (FN Risk)** | The rule looks for the literal string 'comsvcs' in the command line of rundll32. Dynamic assembly or obfuscation of the DLL name avoids direct signature matching while successfully calling the export. |
| Direct API invocation through custom unmanaged PE loader referencing the PID directly instead of 'lsass' string | `Image: C:\Temp\custom_dumper.exe ; Cmd: custom_dumper.exe --pid 684 --output C:\Temp\out.dmp` | **BYPASSED (FN Risk)** | By addressing the process ID rather than the string 'lsass' or 'MiniDump', custom tools implementing MiniDumpWriteDump directly bypass command line keyword rules. |

#### 2. Noisy Enterprise Benign Tests (Live Execution)
| Scenario | CommandLine / Image | Evaluator Result | Rationale |
| :--- | :--- | :--- | :--- |
| Legitimate PowerShell diagnostic script containing lsass process enumeration and parameters including max counts | `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ; Cmd: powershell.exe -ExecutionPolicy Bypass -File C:\Scripts\HealthCheck.` | CLEAN (No Alert) | Contains both 'lsass' and '-ma' indirectly if parsed poorly, but here it matches 'lsass' alongside other parameters that might overlap with naive fuzzy logic, though strictly safe against this specific KQL unless modified. |
| Developer testing crash dump utilities referencing test suites | `Image: C:\Program Files\Debugging Tools for Windows\cdb.exe ; Cmd: cdb.exe -pv -p 684 -c ".dump /mf C:\Dumps\lsass_test.dmp;q"` | CLEAN (No Alert) | Debugging tools targeting lsass.exe for diagnostic validation can generate alerts if detection expands beyond intended utility scopes. |
| EDR or security tooling self-test running detection engineering validation scripts | `Image: C:\Tools\DetectionTests\simulate_dump.exe ; Cmd: simulate_dump.exe --target lsass.exe --mode MiniDumpVerify` | **FALSE POSITIVE HIT** | Internal purple team validation tools or security posture assessments that mention 'lsass' and 'MiniDump' in test scripts without actual malicious intent. |

#### 3. Concrete Tuning & Hardening Recommendations
- Incorporate specific known malicious process names for ProcDump rather than relying solely on the '-ma ' switch to reduce blind spots against renamed binaries.
- Add parent process exclusions for authorized software deployment and management tools (e.g., SCCM/MECM ccmexec.exe, Ansible) to mitigate enterprise noise.
- Expand behavioral monitoring beyond command line strings to include suspicious handle access to lsass.exe (e.g., PROCESS_VM_READ and PROCESS_QUERY_LIMITED_INFORMATION) via kernel telemetry.

---
## Suspicious MSHTA Remote Payload or Scriptlet Execution (`win_mshta_suspicious_execution.yml`)
- **Platform:** `windows` | **Severity:** `HIGH` | **MITRE:** `T1218.005`
- **Deterministic Unit Tests:** **6/6 passed**

**Compiled Microsoft Defender XDR / Sentinel KQL:**
```kql
DeviceProcessEvents
| where FolderPath endswith "\\mshta.exe" and (ProcessCommandLine contains "http://" or ProcessCommandLine contains "https://" or ProcessCommandLine contains "javascript:" or ProcessCommandLine contains "vbscript:" or ProcessCommandLine contains "javascr%" or ProcessCommandLine contains "vbscr%" or ProcessCommandLine contains "GetObject(" or ProcessCommandLine contains "script:" or ProcessCommandLine contains ".hta" or ProcessCommandLine contains "\\") and (not(((ProcessCommandLine contains "C:\\Program Files\\" or ProcessCommandLine contains "C:\\Program Files (x86)\\") and (InitiatingProcessFolderPath endswith "\\msiexec.exe" or InitiatingProcessFolderPath endswith "\\TrustedInstaller.exe"))))
```
**Compiled Splunk SPL:**
```spl
Image="*\\mshta.exe" CommandLine IN ("*http://*", "*https://*", "*javascript:*", "*vbscript:*", "*javascr%*", "*vbscr%*", "*GetObject(*", "*script:*", "*.hta*", "*\\*") NOT (CommandLine IN ("*C:\\Program Files\\*", "*C:\\Program Files (x86)\\*") ParentImage IN ("*\\msiexec.exe", "*\\TrustedInstaller.exe"))
```
*AI Stress-Test temporarily skipped (API unavailable or key not configured).*

---
## Suspicious Persistence via Run Key or Scheduled Task in User-Writable Path (`win_persistence_runkey_schtask.yml`)
- **Platform:** `windows` | **Severity:** `HIGH` | **MITRE:** `T1053.005`, `T1547.001`
- **Deterministic Unit Tests:** **6/6 passed**

**Compiled Microsoft Defender XDR / Sentinel KQL:**
```kql
DeviceProcessEvents
| where ((FolderPath endswith "\\reg.exe" and (ProcessCommandLine contains "add" and ProcessCommandLine contains "\\CurrentVersion\\Run")) or (FolderPath endswith "\\schtasks.exe" and (ProcessCommandLine contains "/create" or ProcessCommandLine contains "-create"))) and (ProcessCommandLine contains "\\AppData\\" or ProcessCommandLine contains "\\Users\\Public\\" or ProcessCommandLine contains "\\Windows\\Temp\\" or ProcessCommandLine contains "\\ProgramData\\" or ProcessCommandLine contains "\\Downloads\\" or ProcessCommandLine contains "%TEMP%" or ProcessCommandLine contains "%APPDATA%") and (not((InitiatingProcessFolderPath endswith "\\IntuneManagementExtension.exe" or InitiatingProcessFolderPath endswith "\\CcmExec.exe" or InitiatingProcessFolderPath endswith "\\msiexec.exe")))
```
**Compiled Splunk SPL:**
```spl
(Image="*\\reg.exe" CommandLine="*add*" CommandLine="*\\CurrentVersion\\Run*") OR (Image="*\\schtasks.exe" CommandLine IN ("*/create*", "*-create*")) CommandLine IN ("*\\AppData\\*", "*\\Users\\Public\\*", "*\\Windows\\Temp\\*", "*\\ProgramData\\*", "*\\Downloads\\*", "*%TEMP%*", "*%APPDATA%*") NOT (ParentImage IN ("*\\IntuneManagementExtension.exe", "*\\CcmExec.exe", "*\\msiexec.exe"))
```
### AI Stress-Test Scorecard: **55/100**
> **Blind-Spot Summary:** The detection rule has a significant blind spot regarding alternative administrative interfaces like PowerShell cmdlets, WMI classes, and direct registry API manipulation (such as native .NET or Python scripts) which bypass process creation telemetry for reg.exe and schtasks.exe entirely. Additionally, reliance on static path substrings leaves the rule vulnerable to 8.3 short-name obfuscation and directory traversal techniques.

#### 1. Adversarial Evasion Tests (Live Execution)
| Scenario | CommandLine / Image | Evaluator Result | Rationale |
| :--- | :--- | :--- | :--- |
| Using short 8.3 path notation for user-writable directories to bypass literal string matching | `Image: C:\Windows\System32\reg.exe ; Cmd: reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v Payload /t REG_SZ /d "C:\PROGR` | CAUGHT | By utilizing 8.3 short paths or directory traversal patterns, the exact string match for '\Users\Public\' or '\ProgramData\' fails while still executing from the target location. |
| Executing schtasks via PowerShell cmdlet or WMI to avoid spawning schtasks.exe directly | `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ; Cmd: powershell.exe -Command "Register-ScheduledTask -TaskName 'Updater' ` | **BYPASSED (FN Risk)** | The rule strictly requires Image to end with schtasks.exe or reg.exe; invoking task creation through native PowerShell cmdlets or WMI objects completely bypasses the image-based detection logic. |
| Using environment variable concatenation and alternate flags for schtasks creation | `Image: C:\Windows\System32\schtasks.exe ; Cmd: schtasks /create /RU "SYSTEM" /TN "Persistence" /TR "c:^\Users^\Public^\malware.exe" /SC ONST` | **BYPASSED (FN Risk)** | The rule checks for specific creation flags like '/create' or '-create' and exact path tokens, but utilizing caret escaping or alternate switch syntaxes can evade naive substring checks on command lines. |

#### 2. Noisy Enterprise Benign Tests (Live Execution)
| Scenario | CommandLine / Image | Evaluator Result | Rationale |
| :--- | :--- | :--- | :--- |
| Legitimate enterprise software installer executed manually via Command Prompt writing to ProgramData | `Image: C:\Windows\System32\reg.exe ; Cmd: reg.exe add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v "VendorApp" /t REG_SZ /d "C:\P` | **FALSE POSITIVE HIT** | Manual admin installations or non-msiexec based software deployment scripts frequently register Run keys pointing to ProgramData, causing false positives as the parent process is cmd.exe rather than msiexec. |
| Developer local testing script configuring a scheduled task pointing to a script in Downloads | `Image: C:\Windows\System32\schtasks.exe ; Cmd: schtasks.exe /create /tn "LocalDevBuild" /tr "C:\Users\dev.user\Downloads\test_runner.bat" /s` | **FALSE POSITIVE HIT** | Developers routinely test automation scripts directly from their Downloads or AppData folders, triggering high-severity alerts for local scheduled task creation. |
| Enterprise management tool or third-party patch agent running custom update actions in AppData | `Image: C:\Windows\System32\reg.exe ; Cmd: reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "CorpHelper" /t REG_SZ /d "C:\` | **FALSE POSITIVE HIT** | Many user-space corporate updaters and custom line-of-business helper applications launched via standard command shells register HKCU run keys pointing to AppData. |

#### 3. Concrete Tuning & Hardening Recommendations
- Expand the parent process filter list to include known legitimate administrative shells and script interpreters (e.g., powershell.exe, wscript.exe, cscript.exe) when accompanied by signed publisher metadata.
- Incorporate specific registry path scoping for HKCU\Software\Microsoft\Windows\CurrentVersion\Run and HKLM\Software\Microsoft\Windows\CurrentVersion\Run to reduce broad command-line false positives.
- Implement executable signature validation (checking for verified Microsoft or trusted vendor certificates) as an exception filter for processes interacting with user-writable run keys.

---
## Suspicious PowerShell Encoded or Download Cradle Execution (`win_powershell_encoded_download_cradle.yml`)
- **Platform:** `windows` | **Severity:** `HIGH` | **MITRE:** `T1059.001`, `T1105`
- **Deterministic Unit Tests:** **7/7 passed**

**Compiled Microsoft Defender XDR / Sentinel KQL:**
```kql
DeviceProcessEvents
| where (FolderPath endswith "\\powershell.exe" or FolderPath endswith "\\pwsh.exe") and (ProcessCommandLine contains "Invoke-Expression" or ProcessCommandLine contains "IEX " or ProcessCommandLine contains "DownloadString" or ProcessCommandLine contains "DownloadFile" or ProcessCommandLine contains "Invoke-WebRequest" or ProcessCommandLine contains "Invoke-RestMethod" or ProcessCommandLine contains " iwr " or ProcessCommandLine contains " irm " or ProcessCommandLine contains "HttpClient" or ProcessCommandLine contains "[scriptblock]::Create" or ProcessCommandLine contains "FromBase64String" or ProcessCommandLine contains "-EncodedCommand" or ProcessCommandLine contains " -enc " or ProcessCommandLine contains " -enco " or ProcessCommandLine contains " -en " or ProcessCommandLine contains " -ec " or ProcessCommandLine contains " -e ") and (not((InitiatingProcessFolderPath endswith "\\IntuneManagementExtension.exe" or InitiatingProcessFolderPath endswith "\\CcmExec.exe" or InitiatingProcessFolderPath endswith "\\BESClient.exe" or InitiatingProcessFolderPath endswith "\\TaniumClient.exe")))
```
**Compiled Splunk SPL:**
```spl
Image IN ("*\\powershell.exe", "*\\pwsh.exe") CommandLine IN ("*Invoke-Expression*", "*IEX *", "*DownloadString*", "*DownloadFile*", "*Invoke-WebRequest*", "*Invoke-RestMethod*", "* iwr *", "* irm *", "*HttpClient*", "*[scriptblock]::Create*", "*FromBase64String*", "*-EncodedCommand*", "* -enc *", "* -enco *", "* -en *", "* -ec *", "* -e *") NOT (ParentImage IN ("*\\IntuneManagementExtension.exe", "*\\CcmExec.exe", "*\\BESClient.exe", "*\\TaniumClient.exe"))
```
### AI Stress-Test Scorecard: **55/100**
> **Blind-Spot Summary:** The rule suffers from blind spots against obfuscated execution flags that utilize character insertion (like backticks) or command-line concatenation, as well as indirect payload retrieval via reflection or local staging files. Additionally, lack of comprehensive parent process filtering for third-party IT tools creates false positive risks.

#### 1. Adversarial Evasion Tests (Live Execution)
| Scenario | CommandLine / Image | Evaluator Result | Rationale |
| :--- | :--- | :--- | :--- |
| PowerShell execution using alternate flag casing and environment variable indirection to break string matching on -EncodedCommand or -enc. | `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ; Cmd: powershell.exe -E`nC`OdEd CoMmAnD SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQ` | **BYPASSED (FN Risk)** | Uses backtick character insertion inside flags, which bypasses simple substring matching on standard flag lists while remaining valid for PowerShell parsing. |
| Dot-sourcing a remote web resource using alternative web client instantiation via reflection rather than standard cmdlets or methods. | `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ; Cmd: powershell.exe -nop -c ". ([System.Reflection.Assembly]::LoadWithPar` | CAUGHT | Avoids keywords like DownloadString, IEX, or Invoke-WebRequest directly by leveraging deep reflection to instantiate the WebClient. |
| Executing a Base64 encoded payload read from an external file via Get-Content, bypassing inline command-line decoding flags. | `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ; Cmd: powershell.exe -nop -c "[System.Text.Encoding]::UTF8.GetString([Syst` | CAUGHT | Does not use standard execution flags like -enc or -EncodedCommand on the command line, shifting the payload storage to a local file. |

#### 2. Noisy Enterprise Benign Tests (Live Execution)
| Scenario | CommandLine / Image | Evaluator Result | Rationale |
| :--- | :--- | :--- | :--- |
| CI/CD automation runner executing a pipeline setup script that uses Invoke-RestMethod for health checking external APIs. | `Image: C:\Program Files\PowerShell\7\pwsh.exe ; Cmd: pwsh.exe -nop -c "$res = Invoke-RestMethod -Uri 'https://api.internal.net/health'; if($` | **FALSE POSITIVE HIT** | Matches the 'Invoke-RestMethod' condition inside standard enterprise automation tools run by non-whitelisted parent processes. |
| IT administration script using scriptblock creation to build dynamic maintenance tasks for workstation deployments. | `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ; Cmd: powershell.exe -ExecutionPolicy Bypass -File C:\Scripts\Deploy-App.p` | **FALSE POSITIVE HIT** | Triggers the '[scriptblock]::Create' signature condition within routine administrative maintenance scripts. |
| Third-party enterprise software installer invoking PowerShell to check package requirements via web download. | `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ; Cmd: powershell.exe -NoProfile -NonInteractive -Command "(New-Object Syst` | **FALSE POSITIVE HIT** | Contains 'DownloadFile' and is spawned by an installer executable that is not present in the rule's parent process exclusion list. |

#### 3. Concrete Tuning & Hardening Recommendations
- Expand the parent process exclusion list to cover common enterprise automation frameworks, CI/CD runners, and software deployment tools (e.g., Jenkins, GitLab runner, SCCM ccmeval).
- Normalize command-line strings in KQL (removing spaces, backticks, and case variations) to capture obfuscated variants before checking for suspicious keywords.
- Correlate process creation with downstream behavioral anomalies, such as unexpected network connections initiated by powershell.exe or process creation of cmd.exe/rundll32.exe from PowerShell.
