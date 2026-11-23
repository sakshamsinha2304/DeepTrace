// DeepTrace local triage rules. These are behavior/string indicators, not family signatures.

rule DT_PowerShell_Encoded_Command : execution
{
  meta:
    title = "Encoded PowerShell command"
    description = "PowerShell and an encoded-command switch occur together."
    technique_id = "T1059.001"
    technique_name = "PowerShell"
  strings:
    $shell = "powershell" nocase ascii wide
    $encoded = "-encodedcommand" nocase ascii wide
    $short = "-enc " nocase ascii wide
  condition:
    $shell and ($encoded or $short)
}

rule DT_PowerShell_DownloadString_Expression : execution network
{
  meta:
    title = "PowerShell web request and expression"
    description = "PowerShell web-client and dynamic-expression strings occur together."
    technique_id = "T1105"
    technique_name = "Ingress Tool Transfer"
  strings:
    $download = "DownloadString" nocase ascii wide
    $invoke = "Invoke-Expression" nocase ascii wide
    $iex = "IEX(" nocase ascii wide
  condition:
    $download and ($invoke or $iex)
}

rule DT_PowerShell_WebClient_File_Download : execution network
{
  meta:
    title = "PowerShell WebClient file download"
    description = "A WebClient file-download method and process launch string occur together."
    technique_id = "T1105"
    technique_name = "Ingress Tool Transfer"
  strings:
    $download = "DownloadFile" nocase ascii wide
    $client = "WebClient" nocase ascii wide
    $start = "Start-Process" nocase ascii wide
  condition:
    $download and $client and $start
}

rule DT_PowerShell_Base64_Gzip : defense_evasion
{
  meta:
    title = "PowerShell Base64 and decompression"
    description = "Base64 decoding and gzip decompression strings occur in the same file."
    technique_id = "T1027"
    technique_name = "Obfuscated Files or Information"
  strings:
    $decode = "FromBase64String" nocase ascii wide
    $gzip = "GzipStream" nocase ascii wide
    $memory = "MemoryStream" nocase ascii wide
  condition:
    $decode and $gzip and $memory
}

rule DT_WScript_Shell_Execution : execution
{
  meta:
    title = "Windows Script Host process launch"
    description = "Windows Script Host and a shell Run method occur together."
    technique_id = "T1059.005"
    technique_name = "Visual Basic"
  strings:
    $wscript = "WScript.Shell" nocase ascii wide
    $run = ".Run(" nocase ascii wide
    $exec = ".Exec(" nocase ascii wide
  condition:
    $wscript and ($run or $exec)
}

rule DT_Command_Shell_Registry_Modification : execution persistence
{
  meta:
    title = "Command shell and registry modification"
    description = "Command-shell execution and a registry-add command occur together."
    technique_id = "T1059.003"
    technique_name = "Windows Command Shell"
  strings:
    $cmd = "cmd.exe" nocase ascii wide
    $add = "reg add " nocase ascii wide
    $run = "CurrentVersion\\Run" nocase ascii wide
  condition:
    $cmd and $add and $run
}

rule DT_Run_Key_Autostart : persistence
{
  meta:
    title = "Run-key persistence strings"
    description = "A Windows Run key path and a registry-setting API occur together."
    technique_id = "T1547.001"
    technique_name = "Registry Run Keys / Startup Folder"
  strings:
    $run = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase ascii wide
    $set = "RegSetValue" nocase ascii wide
    $create = "RegCreateKey" nocase ascii wide
  condition:
    $run and ($set or $create)
}

rule DT_Scheduled_Task_Creation : persistence
{
  meta:
    title = "Scheduled task creation strings"
    description = "Task Scheduler creation command or API strings occur together."
    technique_id = "T1053.005"
    technique_name = "Scheduled Task"
  strings:
    $command = "schtasks" nocase ascii wide
    $create = "/create" nocase ascii wide
    $task_api = "ITaskService" nocase ascii wide
  condition:
    ($command and $create) or $task_api
}

rule DT_Windows_Service_Installation : persistence
{
  meta:
    title = "Windows service installation APIs"
    description = "Service creation and service start APIs occur together."
    technique_id = "T1543.003"
    technique_name = "Windows Service"
  strings:
    $create = "CreateServiceW" ascii
    $start = "StartServiceW" ascii
    $open = "OpenSCManagerW" ascii
  condition:
    $create and ($start or $open)
}

rule DT_Remote_Process_Thread_APIs : defense_evasion
{
  meta:
    title = "Remote process memory and thread APIs"
    description = "Multiple APIs commonly used for remote process injection are imported or present as strings."
    technique_id = "T1055"
    technique_name = "Process Injection"
  strings:
    $open = "OpenProcess" ascii
    $write = "WriteProcessMemory" ascii
    $thread = "CreateRemoteThread" ascii
    $alloc = "VirtualAllocEx" ascii
  condition:
    $open and $write and ($thread or $alloc)
}

rule DT_Process_Hollowing_APIs : defense_evasion
{
  meta:
    title = "Process hollowing API combination"
    description = "Process creation, image unmapping, and remote memory writing strings co-occur."
    technique_id = "T1055.012"
    technique_name = "Process Hollowing"
  strings:
    $create = "CreateProcess" ascii
    $unmap = "NtUnmapViewOfSection" ascii
    $write = "WriteProcessMemory" ascii
  condition:
    $create and $unmap and $write
}

rule DT_LSASS_Process_Access : credential_access
{
  meta:
    title = "LSASS access strings"
    description = "The LSASS process name and a process-access API occur together."
    technique_id = "T1003.001"
    technique_name = "LSASS Memory"
  strings:
    $lsass = "lsass.exe" nocase ascii wide
    $open = "OpenProcess" ascii
    $read = "ReadProcessMemory" ascii
  condition:
    $lsass and ($open or $read)
}

rule DT_Keyboard_Hook_APIs : collection
{
  meta:
    title = "Keyboard capture API combination"
    description = "Keyboard-state and keyboard-hook APIs occur together."
    technique_id = "T1056.001"
    technique_name = "Keylogging"
  strings:
    $state = "GetAsyncKeyState" ascii
    $hook = "SetWindowsHookEx" ascii
    $keyboard = "WH_KEYBOARD" ascii
  condition:
    $state and ($hook or $keyboard)
}

rule DT_System_Discovery_Commands : discovery
{
  meta:
    title = "System discovery command strings"
    description = "Two common system-information commands occur in the same file."
    technique_id = "T1082"
    technique_name = "System Information Discovery"
  strings:
    $system = "systeminfo" nocase ascii wide
    $whoami = "whoami" nocase ascii wide
    $hostname = "hostname" nocase ascii wide
    $ipconfig = "ipconfig" nocase ascii wide
  condition:
    2 of them
}

rule DT_Account_Discovery_Commands : discovery
{
  meta:
    title = "Local account discovery commands"
    description = "Account and group enumeration command strings occur together."
    technique_id = "T1087.001"
    technique_name = "Local Account Discovery"
  strings:
    $users = "net user" nocase ascii wide
    $groups = "net localgroup" nocase ascii wide
    $whoami = "whoami /all" nocase ascii wide
  condition:
    ($users and $groups) or $whoami
}

rule DT_WinInet_Http_Communication : command_and_control
{
  meta:
    title = "Windows HTTP communication APIs"
    description = "HTTP client APIs and URL scheme strings occur together."
    technique_id = "T1071.001"
    technique_name = "Web Protocols"
  strings:
    $open = "InternetOpen" ascii
    $connect = "InternetConnect" ascii
    $url = "https://" nocase ascii wide
    $winhttp = "WinHttpSendRequest" ascii
  condition:
    ($open and $connect and $url) or ($winhttp and $url)
}

rule DT_Dns_Query_And_Domain : command_and_control
{
  meta:
    title = "DNS query API and domain pattern"
    description = "A DNS query API and a domain-related configuration string occur together."
    technique_id = "T1071.004"
    technique_name = "DNS"
  strings:
    $query = "DnsQuery_A" ascii
    $record = "DNS_TYPE_TEXT" ascii
    $server = "NameServer" nocase ascii wide
  condition:
    $query and ($record or $server)
}

rule DT_Shell_Download_And_Execution : execution network
{
  meta:
    title = "Shell download and execution strings"
    description = "A command-line download utility and shell execution string occur together."
    technique_id = "T1105"
    technique_name = "Ingress Tool Transfer"
  strings:
    $curl = "curl " nocase ascii wide
    $wget = "wget " nocase ascii wide
    $shell = "/bin/sh" ascii wide
    $bash = "bash -c" ascii wide
  condition:
    ($curl or $wget) and ($shell or $bash)
}

rule DT_Archive_Utility_And_Staging : collection
{
  meta:
    title = "Archive utility and staging path strings"
    description = "An archive command and a common temporary staging path occur together."
    technique_id = "T1560.001"
    technique_name = "Archive via Utility"
  strings:
    $sevenzip = "7z.exe" nocase ascii wide
    $rar = "rar.exe" nocase ascii wide
    $temp = "\\AppData\\Local\\Temp\\" nocase ascii wide
    $zip = "Compress-Archive" nocase ascii wide
  condition:
    ($sevenzip or $rar or $zip) and $temp
}

rule DT_Upx_Packer_Markers : defense_evasion
{
  meta:
    title = "UPX packer marker"
    description = "Known UPX section or signature markers are present."
    technique_id = "T1027"
    technique_name = "Obfuscated Files or Information"
  strings:
    $upx0 = "UPX0" ascii
    $upx1 = "UPX1" ascii
    $signature = "UPX!" ascii
  condition:
    2 of them
}

rule DT_Anti_Debugging_Api_Combination : defense_evasion
{
  meta:
    title = "Anti-debugging API combination"
    description = "Multiple common debugger-detection APIs occur in the same file."
    technique_id = "T1622"
    technique_name = "Debugger Evasion"
  strings:
    $remote = "CheckRemoteDebuggerPresent" ascii
    $debugger = "IsDebuggerPresent" ascii
    $nt = "NtQueryInformationProcess" ascii
  condition:
    2 of them
}
