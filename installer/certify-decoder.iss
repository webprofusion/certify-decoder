; Certify Decoder — Windows Installer Script (Inno Setup 6)
;
; Registers Certify Decoder in Windows "Open with" / Default Apps for:
;   .pem, .crt, .cer, .der, .pfx, .p12, .csr, .crl, .p7b, .p7c, .key, .pub
; and optionally sets Certify Decoder as the default double-click handler for .pem
; and other certificate/key extensions.
;
; Build with:
;   powershell -ExecutionPolicy Bypass -File installer\build-installer.ps1
; Or directly via ISCC.exe:
;   "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\certify-decoder.iss

#ifndef MyAppVersion
  #define MyAppVersion "0.2.0"
#endif

#ifndef MyExePath
  #define MyExePath "..\target\release\certify-decoder.exe"
#endif

#ifndef MyOutputDir
  #define MyOutputDir "..\target\installer"
#endif

#define MyAppName "Certify Decoder"
#define MyAppPublisher "Webprofusion Pty Ltd"
#define MyAppURL "https://github.com/webprofusion/certify-decoder"
#define MyAppExeName "certify-decoder.exe"
#define MyCapKey "Software\Webprofusion\CertifyDecoder\Capabilities"

[Setup]
AppId={{8C5E2D94-7F31-4A1E-B8C0-9D4E6F2A1B73}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir={#MyOutputDir}
OutputBaseFilename=CertifyDecoderSetup-{#MyAppVersion}-x64
SetupIconFile=..\assets\certify-decoder.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Support both per-user (no admin required) and all-users (elevated) installation
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
; Broadcast SHChangeNotify(SHCNE_ASSOCCHANGED) so Explorer updates "Open with" immediately
ChangesAssociations=yes
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "associate_pem"; Description: "Set {#MyAppName} as the default app for .pem files"; GroupDescription: "File Associations (all certificate/key extensions are always added to 'Open with'):"
Name: "associate_unassigned"; Description: "Set as default for .csr, .key, and .pub files"; GroupDescription: "File Associations (all certificate/key extensions are always added to 'Open with'):"
Name: "associate_windows_certs"; Description: "Also set as default for .crt, .cer, .der, .pfx, .p12, .crl, .p7b, .p7c (overrides Windows Crypto Shell)"; GroupDescription: "File Associations (all certificate/key extensions are always added to 'Open with'):"; Flags: unchecked
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#MyExePath}"; DestDir: "{app}"; DestName: "{#MyAppExeName}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
; ============================================================================
; 1. App Paths (allows launching `certify-decoder` from Run / Shell)
; ============================================================================
Root: HKA; Subkey: "Software\Microsoft\Windows\CurrentVersion\App Paths\{#MyAppExeName}"; ValueType: string; ValueName: ""; ValueData: "{app}\{#MyAppExeName}"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Microsoft\Windows\CurrentVersion\App Paths\{#MyAppExeName}"; ValueType: string; ValueName: "Path"; ValueData: "{app}"

; ============================================================================
; 2. Applications\<exe> Registration (enables Windows "Open with" picker & icon)
; ============================================================================
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}"; ValueType: string; ValueName: "FriendlyAppName"; ValueData: "{#MyAppName}"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\shell\open"; ValueType: string; ValueName: "FriendlyAppName"; ValueData: "{#MyAppName}"
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""

Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".pem"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".crt"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".cer"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".der"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".pfx"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".p12"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".csr"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".crl"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".p7b"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".p7c"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".key"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".pub"; ValueData: ""

; ============================================================================
; 3. ProgIDs for each PKI file category
; ============================================================================
; PEM
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PEM"; ValueType: string; ValueName: ""; ValueData: "PEM Certificate / Key File"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PEM"; ValueType: string; ValueName: "FriendlyTypeName"; ValueData: "PEM Certificate / Key File"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PEM\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PEM\shell\open"; ValueType: string; ValueName: ""; ValueData: "Inspect with {#MyAppName}"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PEM\shell\open"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PEM\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""

; X.509 Certificate (.crt, .cer)
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.Certificate"; ValueType: string; ValueName: ""; ValueData: "X.509 Certificate File"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.Certificate"; ValueType: string; ValueName: "FriendlyTypeName"; ValueData: "X.509 Certificate File"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.Certificate\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.Certificate\shell\open"; ValueType: string; ValueName: ""; ValueData: "Inspect with {#MyAppName}"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.Certificate\shell\open"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.Certificate\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""

; DER (.der)
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.DER"; ValueType: string; ValueName: ""; ValueData: "ASN.1 DER Certificate / Key File"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.DER"; ValueType: string; ValueName: "FriendlyTypeName"; ValueData: "ASN.1 DER Certificate / Key File"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.DER\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.DER\shell\open"; ValueType: string; ValueName: ""; ValueData: "Inspect with {#MyAppName}"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.DER\shell\open"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.DER\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""

; PKCS#12 / PFX (.pfx, .p12)
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PFX"; ValueType: string; ValueName: ""; ValueData: "PKCS#12 / PFX Keystore"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PFX"; ValueType: string; ValueName: "FriendlyTypeName"; ValueData: "PKCS#12 / PFX Keystore"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PFX\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PFX\shell\open"; ValueType: string; ValueName: ""; ValueData: "Inspect with {#MyAppName}"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PFX\shell\open"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PFX\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""

; CSR (.csr)
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.CSR"; ValueType: string; ValueName: ""; ValueData: "Certificate Signing Request"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.CSR"; ValueType: string; ValueName: "FriendlyTypeName"; ValueData: "Certificate Signing Request"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.CSR\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.CSR\shell\open"; ValueType: string; ValueName: ""; ValueData: "Inspect with {#MyAppName}"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.CSR\shell\open"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.CSR\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""

; CRL (.crl)
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.CRL"; ValueType: string; ValueName: ""; ValueData: "Certificate Revocation List"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.CRL"; ValueType: string; ValueName: "FriendlyTypeName"; ValueData: "Certificate Revocation List"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.CRL\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.CRL\shell\open"; ValueType: string; ValueName: ""; ValueData: "Inspect with {#MyAppName}"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.CRL\shell\open"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.CRL\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""

; PKCS#7 / CMS (.p7b, .p7c)
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PKCS7"; ValueType: string; ValueName: ""; ValueData: "PKCS#7 / CMS Certificate Bundle"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PKCS7"; ValueType: string; ValueName: "FriendlyTypeName"; ValueData: "PKCS#7 / CMS Certificate Bundle"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PKCS7\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PKCS7\shell\open"; ValueType: string; ValueName: ""; ValueData: "Inspect with {#MyAppName}"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PKCS7\shell\open"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.PKCS7\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""

; Keys (.key, .pub)
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.Key"; ValueType: string; ValueName: ""; ValueData: "Cryptographic Key File"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.Key"; ValueType: string; ValueName: "FriendlyTypeName"; ValueData: "Cryptographic Key File"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.Key\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.Key\shell\open"; ValueType: string; ValueName: ""; ValueData: "Inspect with {#MyAppName}"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.Key\shell\open"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"
Root: HKA; Subkey: "Software\Classes\CertifyDecoder.Key\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""

; ============================================================================
; 4. OpenWithProgids (ALWAYS registered so Certify Decoder appears as an option
;    in "How do you want to open this file?" and right-click -> "Open with")
; ============================================================================
Root: HKA; Subkey: "Software\Classes\.pem\OpenWithProgids"; ValueType: string; ValueName: "CertifyDecoder.PEM"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.crt\OpenWithProgids"; ValueType: string; ValueName: "CertifyDecoder.Certificate"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.cer\OpenWithProgids"; ValueType: string; ValueName: "CertifyDecoder.Certificate"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.der\OpenWithProgids"; ValueType: string; ValueName: "CertifyDecoder.DER"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.pfx\OpenWithProgids"; ValueType: string; ValueName: "CertifyDecoder.PFX"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.p12\OpenWithProgids"; ValueType: string; ValueName: "CertifyDecoder.PFX"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.csr\OpenWithProgids"; ValueType: string; ValueName: "CertifyDecoder.CSR"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.crl\OpenWithProgids"; ValueType: string; ValueName: "CertifyDecoder.CRL"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.p7b\OpenWithProgids"; ValueType: string; ValueName: "CertifyDecoder.PKCS7"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.p7c\OpenWithProgids"; ValueType: string; ValueName: "CertifyDecoder.PKCS7"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.key\OpenWithProgids"; ValueType: string; ValueName: "CertifyDecoder.Key"; ValueData: ""; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.pub\OpenWithProgids"; ValueType: string; ValueName: "CertifyDecoder.Key"; ValueData: ""; Flags: uninsdeletevalue

; ============================================================================
; 5. Windows Settings -> Apps -> Default Apps (RegisteredApplications / Capabilities)
; ============================================================================
Root: HKA; Subkey: "{#MyCapKey}"; ValueType: string; ValueName: "ApplicationName"; ValueData: "{#MyAppName}"; Flags: uninsdeletekey
Root: HKA; Subkey: "{#MyCapKey}"; ValueType: string; ValueName: "ApplicationDescription"; ValueData: "Native desktop inspector for PEM, CRT, CER, DER, PFX/PKCS#12, CSR, CRL, PKCS#7, and cryptographic key files."
Root: HKA; Subkey: "{#MyCapKey}\FileAssociations"; ValueType: string; ValueName: ".pem"; ValueData: "CertifyDecoder.PEM"
Root: HKA; Subkey: "{#MyCapKey}\FileAssociations"; ValueType: string; ValueName: ".crt"; ValueData: "CertifyDecoder.Certificate"
Root: HKA; Subkey: "{#MyCapKey}\FileAssociations"; ValueType: string; ValueName: ".cer"; ValueData: "CertifyDecoder.Certificate"
Root: HKA; Subkey: "{#MyCapKey}\FileAssociations"; ValueType: string; ValueName: ".der"; ValueData: "CertifyDecoder.DER"
Root: HKA; Subkey: "{#MyCapKey}\FileAssociations"; ValueType: string; ValueName: ".pfx"; ValueData: "CertifyDecoder.PFX"
Root: HKA; Subkey: "{#MyCapKey}\FileAssociations"; ValueType: string; ValueName: ".p12"; ValueData: "CertifyDecoder.PFX"
Root: HKA; Subkey: "{#MyCapKey}\FileAssociations"; ValueType: string; ValueName: ".csr"; ValueData: "CertifyDecoder.CSR"
Root: HKA; Subkey: "{#MyCapKey}\FileAssociations"; ValueType: string; ValueName: ".crl"; ValueData: "CertifyDecoder.CRL"
Root: HKA; Subkey: "{#MyCapKey}\FileAssociations"; ValueType: string; ValueName: ".p7b"; ValueData: "CertifyDecoder.PKCS7"
Root: HKA; Subkey: "{#MyCapKey}\FileAssociations"; ValueType: string; ValueName: ".p7c"; ValueData: "CertifyDecoder.PKCS7"
Root: HKA; Subkey: "{#MyCapKey}\FileAssociations"; ValueType: string; ValueName: ".key"; ValueData: "CertifyDecoder.Key"
Root: HKA; Subkey: "{#MyCapKey}\FileAssociations"; ValueType: string; ValueName: ".pub"; ValueData: "CertifyDecoder.Key"
Root: HKA; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "{#MyAppName}"; ValueData: "{#MyCapKey}"; Flags: uninsdeletevalue

; ============================================================================
; 6. Optional Default Double-Click Handlers (selectable via installer tasks)
; ============================================================================
Root: HKA; Subkey: "Software\Classes\.pem"; ValueType: string; ValueName: ""; ValueData: "CertifyDecoder.PEM"; Tasks: associate_pem; Flags: uninsdeletevalue

Root: HKA; Subkey: "Software\Classes\.csr"; ValueType: string; ValueName: ""; ValueData: "CertifyDecoder.CSR"; Tasks: associate_unassigned; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.key"; ValueType: string; ValueName: ""; ValueData: "CertifyDecoder.Key"; Tasks: associate_unassigned; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.pub"; ValueType: string; ValueName: ""; ValueData: "CertifyDecoder.Key"; Tasks: associate_unassigned; Flags: uninsdeletevalue

Root: HKA; Subkey: "Software\Classes\.crt"; ValueType: string; ValueName: ""; ValueData: "CertifyDecoder.Certificate"; Tasks: associate_windows_certs; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.cer"; ValueType: string; ValueName: ""; ValueData: "CertifyDecoder.Certificate"; Tasks: associate_windows_certs; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.der"; ValueType: string; ValueName: ""; ValueData: "CertifyDecoder.DER"; Tasks: associate_windows_certs; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.pfx"; ValueType: string; ValueName: ""; ValueData: "CertifyDecoder.PFX"; Tasks: associate_windows_certs; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.p12"; ValueType: string; ValueName: ""; ValueData: "CertifyDecoder.PFX"; Tasks: associate_windows_certs; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.crl"; ValueType: string; ValueName: ""; ValueData: "CertifyDecoder.CRL"; Tasks: associate_windows_certs; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.p7b"; ValueType: string; ValueName: ""; ValueData: "CertifyDecoder.PKCS7"; Tasks: associate_windows_certs; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.p7c"; ValueType: string; ValueName: ""; ValueData: "CertifyDecoder.PKCS7"; Tasks: associate_windows_certs; Flags: uninsdeletevalue

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
