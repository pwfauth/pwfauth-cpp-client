<p align="center"><b>English</b> · <a href="README.ar.md">العربية</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.zh-CN.md">简体中文</a></p>

# PWF Auth for Windows · C++ 1.9.0

Try a license key on a Windows PC, then pause it in your [PWF Auth dashboard](https://pwfauth.com/). The next heartbeat takes the sample back to sign-in and explains why. You can also try a customer account, grant an add-on or fetch a protected file.

![Sign-in screen with license and account options](docs/login.png)

## Customer password recovery (1.9.0)

Request a code with the username and the email verified in the customer portal. Show the same message for every accepted request. In a separate step, submit the single-use code within 15 minutes and a new password (10 to 72 bytes). Use the third method instead of the second when two-factor authentication is enabled. Pass the six digits as a string. After success, sign in again. Never log passwords or codes.

~~~text
ForgotPassword(username, email)
ResetPassword(code, newPassword)
ResetPasswordWithOtp(code, newPassword, otp)
~~~

## Run the sample

1. Download the [1.9.0 source ZIP](https://github.com/pwfauth/pwfauth-cpp-client/releases/tag/v1.9.0). Compare its `Get-FileHash` SHA-256 with the published checksum and extract it.
2. Install Visual Studio 2026 with **Desktop development with C++**, the Windows SDK and vcpkg. Open `PWFAuthCpp.slnx`, select **Release / x64** and press **Ctrl+F5**. The first build restores nlohmann-json from the pinned vcpkg manifest.
3. Enter the 64-character app secret from **App settings** in the masked field. Use a test app. You can also supply `PWFAUTH_SECRET` to the process before launch. The sample reads it once, removes it from its own environment and never writes it to a config file.
4. Sign in with a test key. The first successful login may bind this PC. Choose **Account** for username and password sign-in or registration. Registration can consume a license. **Start a free trial** uses this device’s trial if your app allows it.

![Overview with a sample Support ID](docs/dashboard.png)

## What to try

- **Overview** shows the plan, expiry in UTC and time left. Copy the eight-digit Support ID for a ticket. **Diagnostics** copies only the client version, sign-in method, heartbeat interval and reply protocol. Screenshots here use test data.
- **Add-ons** follows the latest heartbeat. Grant an add-on in the dashboard and watch it appear, refresh manually or redeem a one-use add-on key.
- **Protected files** lists accessible names. Choose a file and a new destination. The app verifies the response and SHA-256 before saving. It skips modules and never launches a download.
- **User variables** lets you store a preference such as `theme` with value `dark`. List the names, read it back or delete it. Names accept 1–64 ASCII letters, digits, dots, underscores or hyphens. Values are limited to 4 KiB in UTF-8. Keep secrets out of variables.
- **Change password** ends all sessions for that account. **Check for updates** compares `1.9.0` with your app’s stable channel. It does not install anything.
- **Customer portal** opens in your browser. **Sign out** ends the local session and requests server logout.

### Moving a license

On a device-limit refusal, the key tab offers a move. Confirm only if you intend to unlink **every** device and end active sessions. A successful reset retries login here. Your app’s reset policy and cooldown still apply.

![Move option after a device limit refusal](docs/move-license.png)

## Integrate the client

Copy `PwfClient.cpp`, `PwfClient.h`, `ProductionPolicy.h` and `ServerPublicKey.h` together. Use C++17 and the include paths and libraries in `PWFAuthCpp.vcxproj`. The UI in `main.cpp` and `Desktop.h` is optional. Replace the sample version passed to `CheckUpdate` with your app’s version.

Register `SetSessionEndedCallback` before `StartHeartbeat`. Dispatch callbacks to the UI thread, clear restricted views on termination and call `Logout` on sign-out. Release the client from outside its heartbeat thread. A successful login is required for session operations. Check `Success()` before using a response. Avoid logging raw replies, credentials or hardware identifiers.

The client checks signed V2 replies on fixed HTTPS origins. License login and heartbeat also use the encrypted envelope. A signed `CLIENT_TOO_OLD` refusal asks for an update. Unknown heartbeat failures count toward the failure limit. Rate limits have a separate budget. Keep privileged keys on your backend. A desktop app cannot guarantee secrecy for an embedded credential.

## Build and test from PowerShell 7

```powershell
pwsh -File .\tests\test.ps1
.\bin\Release\PWFAuthCpp.exe
```

The script selects the installed MSVC toolset (v145 or v143), builds Debug and Release, runs `--self-test` and `--ui-smoke` in each, then checks the native controls, response handling and file digests offline. Add `-Screenshots` to refresh the images. A live sign-in requires your own app and a test key or customer account.

[Customer portal](https://pwfauth.com/customer) · [Documentation](https://pwfauth.com/docs) · [YouTube](https://www.youtube.com/@pwfauth) · [1.7.1](https://github.com/pwfauth/pwfauth-cpp-client/tree/v1.7.1)
