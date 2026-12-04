@echo off
cd /d "D:\zcode-bridge"
node sync-token.js
set PORT=8085
set ZCODE_DEFAULT_EFFORT=low
set "ZCODE_SDK_USER_AGENT=ZCode/4.1.2 ai-sdk/provider-utils/4.0.27 runtime/node.js/v24.11.1"
set "ZCODE_IDENTITY_PLATFORM=windows-x64"
set "ZCODE_IDENTITY_OS_VERSION=10.0.26200"
set "ZCODE_IDENTITY_CLIENT_LANGUAGE=unknown"
set "ZCODE_IDENTITY_CLIENT_TIMEZONE=Asia/Jakarta"
zcode-bridge.exe >> bridge.log 2>&1
