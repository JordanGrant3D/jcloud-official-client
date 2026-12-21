; jcloud client - Windows installer
; Compile from anywhere:
;   makensis -DVERSION=1.0.3 client/packaging/windows.nsi
; Requires client/zig-out built for x86_64-windows-gnu with the GUI enabled.

Unicode true
!include "MUI2.nsh"

!define APPNAME "jcloud client"
!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!ifndef SRC
  !define SRC "."
!endif
!ifndef DIST
  !define DIST "../dist"
!endif

Name "${APPNAME}"
OutFile "${DIST}/jcloud-client-windows-x86_64-gui-setup.exe"
InstallDir "$LOCALAPPDATA/jcloud-client"
InstallDirRegKey HKCU "Software/jcloud-client" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
Icon "${SRC}/assets/jcloud-client.ico"
UninstallIcon "${SRC}/assets/jcloud-client.ico"

!define MUI_ICON "${SRC}/assets/jcloud-client.ico"
!define MUI_UNICON "${SRC}/assets/jcloud-client.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR/jcloud-client.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch jcloud client"

!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Section "Install"
  SetOutPath "$INSTDIR"
  File "/oname=jcloud-client.exe" "${SRC}/zig-out/bin/client.exe"
  File "/oname=jcloud-client-tui.exe" "${SRC}/zig-out/bin/client-tui.exe"
  File "${SRC}/zig-out/bin/AppCore.dll"
  File "${SRC}/zig-out/bin/Ultralight.dll"
  File "${SRC}/zig-out/bin/UltralightCore.dll"
  File "${SRC}/zig-out/bin/WebCore.dll"
  File /r "${SRC}/zig-out/bin/resources/*.*"

  WriteUninstaller "$INSTDIR/uninstall.exe"
  File "/oname=jcloud-client.ico" "${SRC}/assets/jcloud-client.ico"
  CreateShortCut "$SMPROGRAMS/${APPNAME}.lnk" "$INSTDIR/jcloud-client.exe" "" "$INSTDIR/jcloud-client.ico" 0
  CreateShortCut "$DESKTOP/${APPNAME}.lnk" "$INSTDIR/jcloud-client.exe" "" "$INSTDIR/jcloud-client.ico" 0

  WriteRegStr HKCU "Software/jcloud-client" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software/Microsoft/Windows/CurrentVersion/Uninstall/jcloud-client" "DisplayName" "${APPNAME}"
  WriteRegStr HKCU "Software/Microsoft/Windows/CurrentVersion/Uninstall/jcloud-client" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software/Microsoft/Windows/CurrentVersion/Uninstall/jcloud-client" "Publisher" "JordanGrant3D"
  WriteRegStr HKCU "Software/Microsoft/Windows/CurrentVersion/Uninstall/jcloud-client" "UninstallString" "$INSTDIR/uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR/jcloud-client.exe"
  Delete "$INSTDIR/jcloud-client-tui.exe"
  Delete "$INSTDIR/AppCore.dll"
  Delete "$INSTDIR/Ultralight.dll"
  Delete "$INSTDIR/UltralightCore.dll"
  Delete "$INSTDIR/WebCore.dll"
  Delete "$INSTDIR/jcloud-client.ico"
  RMDir /r "$INSTDIR/resources"
  Delete "$INSTDIR/uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS/${APPNAME}.lnk"
  Delete "$DESKTOP/${APPNAME}.lnk"

  DeleteRegKey HKCU "Software/jcloud-client"
  DeleteRegKey HKCU "Software/Microsoft/Windows/CurrentVersion/Uninstall/jcloud-client"
SectionEnd
