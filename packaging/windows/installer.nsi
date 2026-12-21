Unicode true
RequestExecutionLevel user

!include "MUI2.nsh"

!ifndef PRODUCT_VERSION
!define PRODUCT_VERSION "0.1.16"
!endif

Name "Foxray"
OutFile "..\..\release\foxray-windows-x86_64-setup.exe"
InstallDir "$LOCALAPPDATA\Programs\Foxray"
InstallDirRegKey HKCU "Software\Foxray" "InstallDir"
SetCompressor /SOLID lzma

!define MUI_ABORTWARNING
!define MUI_ICON "foxray.ico"
!define MUI_UNICON "foxray.ico"
!define MUI_WELCOMEFINISHPAGE_BITMAP "wizard-side.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "wizard-side.bmp"
!define MUI_WELCOMEPAGE_TITLE "Welcome to Foxray"
!define MUI_WELCOMEPAGE_TEXT "Install Foxray for your Windows account.$\r$\n$\r$\nChoose where you want Foxray installed, then finish the setup. You can remove it later from Start Menu or Windows Settings."
!define MUI_DIRECTORYPAGE_TEXT_TOP "Choose where Foxray should be installed. You can change this folder later."
!define MUI_FINISHPAGE_TITLE "Foxray is ready"
!define MUI_FINISHPAGE_TEXT "Foxray has been installed for this Windows account. Sign in with your Mozilla account to connect. Tunnel mode will request administrator permission when you set it up."
!define MUI_FINISHPAGE_RUN "$INSTDIR\Foxray.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Foxray now"
!define MUI_FINISHPAGE_LINK "View Foxray on GitHub"
!define MUI_FINISHPAGE_LINK_LOCATION "https://github.com/block-p/foxray-desktop"
!define MUI_UNCONFIRMPAGE_TEXT_TOP "Remove Foxray and its Start Menu shortcuts from this account?"
!define MUI_UNFINISHPAGE_TITLE "Foxray was removed"
!define MUI_UNFINISHPAGE_TEXT "Foxray and its program files were removed. Your account data and settings were left in place."
ReserveFile "wizard-side.bmp"

VIProductVersion "${PRODUCT_VERSION}.0"
VIAddVersionKey /LANG=1033 "ProductName" "Foxray"
VIAddVersionKey /LANG=1033 "ProductVersion" "${PRODUCT_VERSION}"
VIAddVersionKey /LANG=1033 "FileDescription" "Foxray Desktop Installer"
VIAddVersionKey /LANG=1033 "CompanyName" "Foxray contributors"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH
!insertmacro MUI_LANGUAGE "English"

BrandingText "Foxray Desktop ${PRODUCT_VERSION}"

Function .onInit
    SetShellVarContext current
FunctionEnd

Section "Foxray" SEC_FOXRAY
    SectionIn RO
    SetShellVarContext current
    SetOutPath "$INSTDIR"
    File /oname=Foxray.exe "..\..\target\release\foxray.exe"
    File /oname=foxray.ico "foxray.ico"

    CreateDirectory "$SMPROGRAMS\Foxray"
    CreateShortcut "$SMPROGRAMS\Foxray\Foxray.lnk" "$INSTDIR\Foxray.exe" "" "$INSTDIR\foxray.ico"
    WriteUninstaller "$INSTDIR\Uninstall.exe"
    CreateShortcut "$SMPROGRAMS\Foxray\Uninstall Foxray.lnk" "$INSTDIR\Uninstall.exe"

    WriteRegStr HKCU "Software\Foxray" "InstallDir" "$INSTDIR"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "DisplayName" "Foxray"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "DisplayVersion" "${PRODUCT_VERSION}"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "Publisher" "Foxray"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "DisplayIcon" "$INSTDIR\foxray.ico"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "URLInfoAbout" "https://github.com/block-p/foxray-desktop"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "NoModify" 1
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "NoRepair" 1
SectionEnd

Section "Uninstall"
    SetShellVarContext current
    Delete "$SMPROGRAMS\Foxray\Foxray.lnk"
    Delete "$SMPROGRAMS\Foxray\Uninstall Foxray.lnk"
    RMDir "$SMPROGRAMS\Foxray"
    Delete "$INSTDIR\foxray.ico"
    Delete "$INSTDIR\Foxray.exe"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"
    DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray"
    DeleteRegKey HKCU "Software\Foxray"
SectionEnd
