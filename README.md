<p align="center"><b>English</b> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.ar.md">العربية</a></p>
<p align="center">Video tutorials: <a href="https://www.youtube.com/@pwfauth">youtube.com/@pwfauth</a></p>

# PWF Auth Native C++ Desktop Sample

An English Windows desktop client written in native C++17. It mirrors the same
license flow as the C# and Python samples:

- encrypted license login and HWID binding;
- live heartbeat with server-driven session termination (the kill switch);
- moving a license to a new PC;
- complete license summary, flattened response table, and raw JSON;
- explicit logout that frees the server session

![The dashboard after signing in](docs/dashboard.png)

The PWF Auth site does not publish a C++ package. This sample therefore implements
the documented protocol directly with Windows APIs:

- WinHTTP for HTTPS;
- Windows CNG for SHA-256, AES-256-CBC, HMAC-SHA256, and secure IV generation;
- the Windows cryptography `MachineGuid` for the hardware ID (the same value the
  .NET, Python and Node packages use, so one PC counts as one device);
- `nlohmann-json`, restored automatically through the included vcpkg manifest

`PwfClient.h` / `PwfClient.cpp` are the reusable part: copy them into your own
application

## What it shows

- **Sign in with a license key.** `Login` binds the key to this computer. The
  dashboard then shows the key's status, type, expiry and time left, who sold the
  key, and every field of the reply
- **The kill switch.** `StartHeartbeat` runs after sign-in. When you ban, pause or
  reset the key in your dashboard, or it expires, the client calls the
  session-ended callback, and the app returns to the sign-in page with the reason
  - Only an encrypted reply counts as an answer. Three beats in a row without one
    end the session with `NETWORK_LOST`, or with `CLOCK_SKEW` when the server kept
    refusing this computer's clock. Moving the PC clock therefore cannot keep a
    banned key running
  - HTTP 429 has its own, larger budget (10 beats), because shared IPs get rate
    limited legitimately
- **A wrong clock repairs itself.** When the server refuses a request because the
  PC's clock is more than five minutes off, it sends its own time. The client
  shifts its timestamps by the difference and sends the request once more
- **Move a license to a new PC.** When the key is bound to another computer
  (`HWID_MISMATCH` or `DEVICE_LIMIT`), the sign-in page offers **Move this license
  to this PC**. This uses `ResetHardwareId`, then signs in again. The developer's
  cooldown applies between two moves (12 hours by default)

  ![Move this license to this PC](docs/move-license.png)

- **Independent server authentication.** Every reply must carry a valid server RSA
  signature bound to this exact request. Knowing the app secret is insufficient to
  forge that signature. Unsigned, altered or replayed replies are rejected before parsing
- **Clear errors** for no connection (`PwfNetworkError`), a refused application
  secret (HTTP 401) and a reply that is not the API's JSON (`PwfHttpError`)

## Configure

Replace the placeholder near the top of `main.cpp`:

```cpp
constexpr char APP_SECRET[] = "YOUR_64_CHARACTER_APP_SECRET";
```

Runtime environment overrides are disabled in all build configurations. The client
uses only `https://pwfauth.com`, refuses alternate constructor origins and follows no
redirects. Configure the app secret at build time; never commit a real secret

`ServerPublicKey.h` contains the pinned public verification key for the matching
server deployment. Include it and `ProductionPolicy.h` when copying PwfClient into
another project. The matching server signing support is deployed on pwfauth.com.
The private signing key remains on the server and is never distributed with this client

## Build and run

Open `PWFAuthCpp.slnx` in Visual Studio, select `Debug | x64`, and press `F5`.
The project restores its vcpkg dependency locally during the first build

The executable is written to:

```text
bin\Debug\PWFAuthCpp.exe
```

The application runs an offline AES/HMAC round-trip self-test before showing the
sign-in window. A real login still requires the application secret and a valid key

## Only a success keeps the heartbeat going (1.7.1)

An encrypted failure with a code the client does not know (a code added later, a server error) used to
start every count over, so a server that never confirmed the session again left the program running.
It is now a beat without an answer: `maxHeartbeatFailures` in a row end the session with `NETWORK_LOST`,
and an encrypted `RATE_LIMITED` uses the `maxRateLimitedBeats` budget. Replies already had a size limit
in this client: 4 MB, and 24 MB for a protected file

- The User-Agent is now `PwfAuthCpp/1.7.1`

Copy the new `PwfClient.cpp` into your project; `PwfClient.h`, `ServerPublicKey.h` and
`ProductionPolicy.h` are unchanged

## Signed replies, version 2 (1.7)

Every request now sends `X-PWF-Reply-Version: 2`, and `PwfClient` accepts a reply only when the
server's signature (PWF-REPLY-V2) also covers the query string, the `Authorization` header and the
app secret of that request. A proxy that sends a call to another app with that app's secret, or
changes the request on the way, gets a reply the client refuses with `PwfSecurityError`, and so does
a reply signed the old way (PWF-REPLY-V1)

- The User-Agent is now `PwfAuthCpp/1.7`
- pwfauth.com signs both versions, so programs built with 1.6 and older keep working

Copy the new `PwfClient.cpp` into your project; `PwfClient.h`, `ServerPublicKey.h` and
`ProductionPolicy.h` are unchanged

## Machine id - 2026-11-29 (1.6)

`PwfClient` binds a license to the Windows MachineGuid, read from the 64-bit view of the
registry: the same id the .NET, Python and Node packages send, now in 32-bit programs too.
When Windows gave no MachineGuid, 1.5 and older sent the computer name instead, or
`unknown-host` when even that failed, and other PCs could share those. 1.6 sends nothing
made up: on such a PC `Login`, `AccountLogin` and `HardwareId()` throw `PwfHardwareIdError`

```cpp
try
{
    PwfResponse login = client.Login(licenseKey);
    if (!login.Success())
        return ShowError(login.Message());
}
catch (const PwfHardwareIdError& error)
{
    return ShowError(error.what());   // this PC has no Windows machine id
}
```

- Every PC with a MachineGuid sends exactly the id it sent before, so no key has to move
- The User-Agent is now `PwfAuthCpp/1.6`

Copy the new `PwfClient.h` and `PwfClient.cpp` into your project; `ServerPublicKey.h` and
`ProductionPolicy.h` are unchanged

## Protected files - 2026-11-07 (1.5)

A protected file is a file your program needs that is kept on the PWF Auth server and given
only to a signed-in program (add it in the panel: App settings → Files). A check inside a DLL
can be patched out, but a part that stays on the server cannot: keep something the DLL cannot
run without in a protected file, and a copy that skipped the sign-in has nothing to run.
`PwfClient` now has:

| Function | What it does |
|---|---|
| `GetResource(name)` | Fetches a file after `Login` or `AccountLogin`. `bytes` is the file, checked against the SHA-256 the server sent |
| `ListResources()` | `names` is the list of files this customer can fetch |

```cpp
PwfClient client(appSecret);

PwfResponse login = client.Login(licenseKey);
if (!login.Success())
    return ShowError(login.Message());
client.StartHeartbeat();

PwfResource core = client.GetResource("core.dat");
if (!core.Success())
    return ShowError(core.Message());          // NOT_FOUND, SESSION_EXPIRED, RATE_LIMITED

// the loader passes the bytes to its DLL in memory: nothing is written to disk
using StartFn = bool (*)(const unsigned char* data, std::size_t size);
HMODULE dll = LoadLibraryW(L"MyCore.dll");
auto start = reinterpret_cast<StartFn>(GetProcAddress(dll, "Start"));
start(core.bytes.data(), core.bytes.size());
```

- A refusal comes back as a failed reply, like `Login`. A call without a session throws, and
  bytes that do not match their SHA-256 throw `PwfSecurityError`
- Each customer's copy carries their own mark, so a copy that turns up leads back to a key.
  The bytes therefore differ from customer to customer: do not compare them with a fixed hash
  in your program
- In a binary file the mark comes after the last byte, so let your DLL ignore anything after
  its data. In a text file it is invisible characters
- A session can fetch 60 files an hour, so fetch a file once at start, not in a loop. A file
  can be up to 10 MB

Copy the new `PwfClient.h` and `PwfClient.cpp` into your project; `ServerPublicKey.h` and
`ProductionPolicy.h` are unchanged

## Blocked networks - 2026-10-13 (1.4)

Some networks block the name `pwfauth.com` (Etisalat in the UAE answers "no such domain"),
so the app could not reach the license server without a VPN. `PwfClient` now tries the same
server under a second name, `https://pwfauth.net`, when `pwfauth.com` gives no reply at all:

- only when the request certainly never reached a server (the name does not resolve, no
  connection, the secure connection is refused), or on a timeout before this client ever
  got a reply;
- a reply, even an error reply, is never sent to the other name;
- once `pwfauth.net` answers, the client stays on it until it is closed;
- both names are fixed in `ProductionPolicy.h`; the server, the signing key and every reply
  check are the same

Copy the new `PwfClient.cpp`, `PwfClient.h` and `ProductionPolicy.h` into your app and
rebuild. Nothing else changes

## Dropped connections - 2026-10-12 (1.3.1)

When a request gets no reply at all, usually a connection closed on the way (Windows error
10054 or WinHTTP error 12030), `PwfClient` now sends the same request once more on a new
connection, 300 ms later. Before, such a call failed with `PwfNetworkError`
"Cannot reach the license server". Only that case is retried: a reply (even an error reply),
a reply that drops while it is read, and a timeout are never sent twice. Nothing else
changed: same signing key, same functions

## Customer accounts - 2026-10-12 (1.3)

Besides licence keys, your customers can have an account with a username and a password
(turn customer accounts on for the app in the panel). `PwfClient` now has:

| Function | What it does |
|---|---|
| `RegisterAccount(username, password, email)` | Creates an account |
| `RegisterAccountWithKey(username, password, key, email)` | Creates an account that takes a key's time (the key is used up) |
| `AccountLogin(username, password)` | Signs the account in on this PC; start the heartbeat afterwards, like after `Login` |
| `ChangeAccountPassword(username, current, new)` | Changes the password (every session of the account is signed out) |
| `RedeemKey(username, password, key)` / `RedeemKey(key)` | Adds a key's time to an account (the second one uses the signed-in session) |

```cpp
PwfClient client(appSecret);

PwfResponse made = client.RegisterAccount("alice", "a-strong-password", "alice@example.com");
if (!made.Success() && made.ErrorCode() != "USERNAME_EXISTS")
    return ShowError(made.Message());          // written for the customer

PwfResponse login = client.AccountLogin("alice", "a-strong-password");
if (!login.Success())
    return ShowError(login.Message());         // INVALID_CREDENTIALS, BANNED, EXPIRED, ...

client.SetSessionEndedCallback([](const std::string& code, const std::string& message) {
    // banned, paused, expired, signed out from the panel: close your app here
});
client.StartHeartbeat();

// later: a key bought from a reseller adds its time to the account
PwfResponse added = client.RedeemKey("XXXXX-XXXXX-XXXXX-XXXXX");
```

Copy the new `PwfClient.h` and `PwfClient.cpp` into your project; `ServerPublicKey.h` and
`ProductionPolicy.h` are unchanged from 1.2

## New server key - 2026-10-11 (1.2)

PWF Auth signs its replies with a new key. Copy the new `ServerPublicKey.h` (and `PwfClient.cpp`) into your
project and rebuild: a build with the old key refuses every reply from the current server

## Security update - 2026-10-09

Rebuild and redistribute applications that embed an older version of this sample.
Existing EXEs do not gain this protection automatically. PWFAUTH_BASE_URL and
PWFAUTH_SECRET environment overrides are no longer supported, in Debug or Release.
The reusable client accepts only the production HTTPS origin and disables redirects

Every HTTP request includes a fresh 256-bit nonce. Before parsing a reply, the client
verifies an RSA-3072 / PKCS#1 v1.5 / SHA-256 signature using its pinned public key.
The signed transcript binds the nonce, method, endpoint, request body hash, response
status and response body hash. AES/HMAC verification remains in place. Unsigned
proxy or CDN errors are rejected too and can appear as verification failures

Validation included Release x64 compilation, PHP/Windows CNG interoperability,
rejection of altered and replayed replies, and actual production HTTPS login with
valid and invalid synthetic licenses, heartbeat and logout. The original client
accepted an invalid key from the reported local emulator; the updated client ignored
the emulator environment override and sent no requests to it

This closes the reported redirection/emulation path. It does not guarantee resistance
to an attacker patching the executable itself on a computer they control
