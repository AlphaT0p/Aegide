; Aegide installer hooks: the protection service lives next to the UI as aegide-service.exe.

!macro NSIS_HOOK_PREINSTALL
  ; Update: stop the running service so its executable can be replaced.
  IfFileExists "$INSTDIR\aegide-service.exe" 0 +2
    nsExec::ExecToLog '"$INSTDIR\aegide-service.exe" --stop'
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Creates the service, or points the existing one at the new binary, then starts it.
  Push $0
  nsExec::ExecToLog '"$INSTDIR\aegide-service.exe" --install'
  Pop $0
  StrCmp $0 "0" +4
    SetErrorLevel 1
    MessageBox MB_OK|MB_ICONSTOP "Aegide could not install or start its protection service (code $0)." /SD IDOK
    Abort
  Pop $0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Quarantine and logs in %ProgramData%\Aegide are kept on purpose.
  nsExec::ExecToLog '"$INSTDIR\aegide-service.exe" --uninstall'
  ; Logon entry written by the UI (tauri-plugin-autostart) for the uninstalling user.
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Aegide"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run" "Aegide"
!macroend
