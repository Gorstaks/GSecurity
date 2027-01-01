@echo off

:: Step 1: Elevate
>nul 2>&1 fsutil dirty query %systemdrive% || echo CreateObject^("Shell.Application"^).ShellExecute "%~0", "ELEVATED", "", "runas", 1 > "%temp%\uac.vbs" && "%temp%\uac.vbs" && exit /b
DEL /F /Q "%temp%\uac.vbs"

:: Step 2: Initialize environment
setlocal EnableExtensions EnableDelayedExpansion

:: Script dir
cd /d "%~dp0"

rem :: Perms
rem takeown /f %windir%\System32\Oobe\useroobe.dll /A
rem icacls %windir%\System32\Oobe\useroobe.dll /reset
rem icacls %windir%\System32\Oobe\useroobe.dll /inheritance:r
rem for %%L in (A B C D E F G H I J K L M N O P Q R S T U V W X Y Z) do (
rem     if exist "%%L:\" (
rem         takeown /f "%%L:\\" /a
rem         icacls "%%L:\\" /remove Everyone /remove "Authenticated Users" /grant Administrators:F /grant System:F rem /grant "CONSOLE LOGON":M /grant Users:RX
rem     )
rem )

rem :: Execute Powershell (.ps1) files alphabetically (non-blocking)
rem for /f "tokens=*" %%A in ('dir /b /o:n *.ps1') do (
rem     powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -File "%%A"
rem )

:: Execute Registry (.reg) files alphabetically
for /f "tokens=*" %%C in ('dir /b /o:n *.reg') do (
    reg import "%%C"
)

:: SvcHostSplitDisable - isolate every service into its own svchost process
for /f "tokens=*" %%S in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services"') do (
    reg add "%%S" /v SvcHostSplitDisable /t REG_DWORD /d 1 /f >nul 2>&1
)

:: UAC
Reg.exe add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v "EnableLUA" /t REG_DWORD /d 1 /f
Reg.exe add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v "ConsentPromptBehaviorAdmin" /t REG_DWORD /d "5" /f
Reg.exe add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v "ConsentPromptBehaviorUser" /t REG_DWORD /d "1" /f

:: Services
sc config VNC start= disabled
sc stop VNC
sc config FileZilla Server start= disabled
sc stop FileZilla Server
sc config OpenSSH start= disabled
sc stop OpenSSH
sc config vsftpd start= disabled
sc stop vsftpd
sc config TeamViewer start= disabled
sc stop TeamViewer
sc config AnyDesk start= disabled
sc stop AnyDesk
sc config LogMeIn start= disabled
sc stop LogMeIn
sc config Radmin start= disabled
sc stop Radmin
sc config SsdpSrv start= disabled
sc stop SsdpSrv
sc config upnphost start= disabled
sc stop upnphost
sc config TelnetServer start= disabled
sc stop TelnetServer
sc config sshd start= disabled
sc stop sshd
sc config ftpsvc start= disabled
sc stop ftpsvc
sc config seclogon start= disabled
sc stop seclogon
sc config LanmanServer start= disabled
sc stop LanmanServer
sc config WinRM start= disabled
sc stop WinRM
sc config RemoteRegistry start= disabled
sc stop RemoteRegistry
sc config SNMP start= disabled
sc stop SNMP
sc config RasMan start= disabled
sc stop RasMan
sc config SstpSvc start= disabled
sc stop SstpSvc

:: Bios tweak
%windir%\system32\bcdedit.exe /set nx AlwaysOn

:: Users
net user defaultuser0 /delete

:: Label
label C: Windows

:: Bufferbloat
netsh int tcp set global autotuninglevel=restricted

:: Security Policy
lgpo /s GSecurity.inf

:: Secure Windowses
takeown /f %windir%\system32\consent.exe /A
icacls %windir%\system32\consent.exe /reset
icacls %windir%\system32\consent.exe /inheritance:r
icacls %windir%\system32\consent.exe /grant:r "Console Logon":RX
powershell.exe -NoProfile -Command "New-NetFirewallRule -DisplayName 'Block_SID_S-1-5-4_In' -Direction inbound -Action Block -LocalUser 'O:LSD:(D;;CC;;;S-1-2-1)(A;;CC;;;S-1-5-4)' -Enabled True"
powershell.exe -NoProfile -Command "New-NetFirewallRule -DisplayName 'Block_SID_S-1-5-4_Out' -Direction outbound -Action Block -LocalUser 'O:LSD:(D;;CC;;;S-1-2-1)(A;;CC;;;S-1-5-4)' -Enabled True"
powershell.exe -NoProfile -Command "New-NetFirewallRule -DisplayName 'Block_SID_S-1-5-14_In' -Direction inbound -Action Block -LocalUser 'O:LSD:(D;;CC;;;S-1-2-1)(A;;CC;;;S-1-5-14)' -Enabled True"
powershell.exe -NoProfile -Command "New-NetFirewallRule -DisplayName 'Block_SID_S-1-5-14_Out' -Direction outbound -Action Block -LocalUser 'O:LSD:(D;;CC;;;S-1-2-1)(A;;CC;;;S-1-5-14)' -Enabled True"
powershell.exe -NoProfile -Command "New-NetFirewallRule -DisplayName 'Block_SID_S-1-5-6_In' -Direction inbound -Action Block -LocalUser 'O:LSD:(D;;CC;;;S-1-2-1)(A;;CC;;;S-1-5-6)' -Enabled True"
powershell.exe -NoProfile -Command "New-NetFirewallRule -DisplayName 'Block_SID_S-1-5-6_Out' -Direction outbound -Action Block -LocalUser 'O:LSD:(D;;CC;;;S-1-2-1)(A;;CC;;;S-1-5-6)' -Enabled True"
powershell.exe -NoProfile -Command "New-NetFirewallRule -DisplayName 'Block_SID_S-1-5-18_In' -Direction inbound -Action Block -LocalUser 'O:LSD:(D;;CC;;;S-1-2-1)(A;;CC;;;S-1-5-18)' -Enabled True"
powershell.exe -NoProfile -Command "New-NetFirewallRule -DisplayName 'Block_SID_S-1-5-18_Out' -Direction outbound -Action Block -LocalUser 'O:LSD:(D;;CC;;;S-1-2-1)(A;;CC;;;S-1-5-18)' -Enabled True"

:: Block Ads
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v "AutoConfigURL" /t REG_SZ /d "https://raw.githubusercontent.com/Gorstaks/Pac/refs/heads/main/BlockAdsLite.pac" /f

:: Restart
shutdown /r /t 0