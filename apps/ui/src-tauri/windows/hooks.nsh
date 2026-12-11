; Aegide installer hooks: the protection service lives next to the UI as aegide-service.exe.

!macro NSIS_HOOK_PREINSTALL
  ; Update: stop the running service so its executable can be replaced.
  IfFileExists "$INSTDIR\aegide-service.exe" 0 +2
    nsExec::ExecToLog '"$INSTDIR\aegide-service.exe" --stop'
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Creates the service, or points the existing one at the new binary, then starts it.
  nsExec::ExecToLog '"$INSTDIR\aegide-service.exe" --install'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Quarantine and logs in %ProgramData%\Aegide are kept on purpose.
  nsExec::ExecToLog '"$INSTDIR\aegide-service.exe" --uninstall'
  ; Logon entry written by the UI (tauri-plugin-autostart) for the uninstalling user.
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Aegide"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run" "Aegide"
!macroend
