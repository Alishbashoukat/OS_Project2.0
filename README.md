# Two-Factor Lock Screen with Email OTP for Windows and Linux

A two-factor lock screen for Windows and Linux, built with ASP.NET Core, C#, HTML/JavaScript and a WPF popup.

The computer unlocks only after two proofs of identity: first the real operating-system password, then a one-time password (OTP) sent by email. After the OTP is accepted, the server issues a signed JWT. One `Program.cs` runs on both Windows and Linux and chooses the platform-specific parts at runtime.

> **Project status:** This is a university course project for demonstration and study. It is an application-level lock and does not replace the operating system's own login screen. Read [Scope and Limitations](#scope-and-limitations) before relying on it.

**Operating System Project, Department of Computer Science, Sindh Madressatul Islam University (SMIU)**

## Contents

- [Overview](#overview)
- [Two Versions](#two-versions)
- [Features](#features)
- [Technology Stack](#technology-stack)
- [Architecture](#architecture)
- [Repository Structure](#repository-structure)
- [How the Application Works](#how-the-application-works)
- [Requirements](#requirements)
- [Getting Started](#getting-started)
- [Running the Application](#running-the-application)
- [Using the Lock Screen](#using-the-lock-screen)
- [Backend API](#backend-api)
- [Configuration](#configuration)
- [Windows and Linux Support](#windows-and-linux-support)
- [Build and Publish](#build-and-publish)
- [Testing](#testing)
- [Security and Permissions](#security-and-permissions)
- [Troubleshooting](#troubleshooting)
- [Challenges We Faced](#challenges-we-faced)
- [Scope and Limitations](#scope-and-limitations)
- [Future Improvements](#future-improvements)
- [References](#references)
- [License](#license)
- [Project Information](#project-information)

## Overview

Most laptops are protected by a single password. A password can be guessed, seen over a shoulder, or reused from another account, and once someone knows it the whole computer is open. Banks and email services already ask for a second proof of identity, but a normal laptop login rarely does. This project adds that missing step.

The application has three main parts:

- **Server (`DemoProject`):** An ASP.NET Core web server written in C# that runs on port 5000 of the same computer. It checks the password through the operating system, creates and verifies OTPs, issues JWTs, keeps the lock state and writes the log.
- **Web pages (`wwwroot`):** `index.html` (login), `otp.html` (OTP entry) and `phone.html` (phone login). The same pages work on both systems.
- **Lock window:** On Windows, a small WPF popup (`OTPwindow`). On Linux, a full-screen browser window (Firefox or Chromium) in kiosk mode, watched by a watchdog that restarts it if it is closed.

Only the password check and the lock window differ between Windows and Linux. The Linux version was developed and tested on an Ubuntu virtual machine.

### Project goals

- Require both the account password and an email OTP before unlocking.
- Let the operating system check the password, so the program never stores it.
- Keep one code base for Windows and Linux.
- Offer a phone login option on the same Wi-Fi.
- Record every important event in a log.
- Version 2: store the OTP only as a hash, expire it in 15 seconds, block after 3 wrong OTPs and issue a signed JWT.

## Two Versions

The project exists in two versions. Version 1 was finished and working on both systems first. To avoid risking it, the folder was copied as `DemoProjectCopy` and the extra security features were added there.

| Item | Version 1 (`DemoProject`) | Version 2 (`DemoProjectCopy`) |
|---|---|---|
| OTP lifetime | 5 minutes | 15 seconds, counted after the email is sent |
| Wrong OTP attempts | 5, then 60-second block | 3, then 60-second block |
| Wrong password attempts | 5, then 60-second block | 5, then 60-second block (unchanged, kept in memory) |
| OTP in memory | Plain text | HMAC-SHA256 hash only |
| OTP in log file | Yes | No |
| Proof of login | Server state | Signed JWT (RS256) |
| Key from password and OTP | No | Yes (PBKDF2 and HKDF) |
| Block after restart | Lost | Kept in a file |
| Status shows | Stage | Stage, OTP seconds left, block seconds left |

This repository contains **Version 2**. Version 1 is at <https://github.com/Alishbashoukat/OSproject>.

## Features

### Two-step login

- Step 1: the account password is checked by the operating system (`LogonUser` on Windows, PAM on Linux). The program never stores the password.
- Step 2: a random 6-digit OTP, made with a cryptographic random generator, is sent by SMTP to the receiver email from the configuration file.

### Version 2 security features

1. **JWT (RS256).** After a correct OTP, the server issues a token signed with an RSA 3072-bit private key and checked with the matching public key. Claims: `name`, `session_id`, `login_method`, `key_bind`, `jti`, issuer `OSLock`, audience `OSLockClient`, expiry 15 minutes.
2. **OTP stored only as a hash.** The server keeps only an HMAC-SHA256 hash of the OTP, made with a random 32-byte key stored in `otp-hmac.key`. The OTP is not written to the log.
3. **Key from password and OTP.** The password is turned into a key with PBKDF2-SHA256 (600,000 iterations, random 16-byte salt, 32-byte key). The OTP and the session id are mixed in with HKDF-SHA256 to make a session key. This key exists only if both factors are correct. A value made from it (`key_bind`) is placed in the JWT.
4. **AES-256-GCM session check.** The session key encrypts and decrypts the session id as a check that the key works. It does not encrypt user data.
5. **OTP expires in 15 seconds.** The timer starts after the email is sent, so a slow email does not use up the time. In demo mode it starts immediately.
6. **Three wrong OTPs cause a block.** The system returns to the locked state, the session key is deleted and login is refused for 60 seconds. The block is saved in `security-data/otp_state.json`, so a restart does not remove it.
7. **Protected route and logout.** `/api/secure` accepts only a valid token for the current session. After logout, the old token is rejected.
8. **Timers in the status.** The status API reports the OTP seconds left and the block seconds left, and the pages show them.

### Other features

- **Full-screen lock** that cannot be closed during normal operation; a watchdog restarts the lock window if it is closed.
- **Works on Windows and Linux** from the same server code and pages.
- **Receiver email can be changed** in the configuration file.
- **Phone login:** a phone on the same Wi-Fi opens a local address, enters a one-time code and finishes the login. Other devices cannot use the laptop-only functions.
- **Protection against guessing:** wrong-attempt limits for both the password and the OTP.
- **Safe testing options:** `LockMode` allows testing in a normal window, `Mail:Enabled` allows a demo mode without email, and an emergency exit key (`Ctrl+Shift+F12`) closes the lock if something goes wrong.
- **Complete log:** every login event is saved with its time in `login_log.txt`.
- **Built-in components only:** Version 1 uses only .NET libraries and operating-system components. Version 2 additionally uses two Microsoft NuGet packages for the JWT.

## Technology Stack

### Server

| Technology | Role |
|---|---|
| C# and .NET 10 | Server logic, OTP generation, logging and process control |
| ASP.NET Core (Kestrel) | Local web server for the pages and the API |
| `System.Net.Mail` (SmtpClient) | Sending the OTP over SMTP |
| `System.Security.Cryptography` | Secure random OTP; Version 2: RSA, HMAC, PBKDF2, HKDF, AES-GCM |
| `System.Diagnostics.Process` | Starting and watching the popup or kiosk browser |
| `advapi32.dll` (`LogonUser`) | Windows password check |
| `libpam` | Linux password check |
| `System.IdentityModel.Tokens.Jwt` 8.x (NuGet, Microsoft) | Version 2: creating and validating the JWT |
| `Microsoft.IdentityModel.Tokens` 8.x (NuGet, Microsoft) | Version 2: signing keys and token validation |

### Front end

| Technology | Role |
|---|---|
| HTML and JavaScript | Login, OTP and phone pages in `wwwroot` |
| WPF | OTP popup on Windows |

## Architecture

```
          Lock screen                        OS password check
   (WPF popup on Windows /               Windows: LogonUser, Linux: PAM
    kiosk browser on Linux)                          ^
            |                                        | verify password
            | password / OTP                         |
            v                                        |
   +--------------------------------------------------+
   |        ASP.NET Core server (DemoProject)         | ---- send OTP ----> SMTP mail server
   |                  port 5000                       |                     (Gmail -> receiver email)
   +--------------------------------------------------+
            ^        |                    |
            |        | events             | keys, block state (Version 2)
   code     |        v                    v
   Phone page    login_log.txt        security-data folder
 (same Wi-Fi)
```

### Version 2 state machine

```
            correct password
  Locked ----------------------> OtpPending ---- correct OTP within 15 s ----> Unlocked
    ^  ^                            |                                            |
    |  +---- 15 s pass -------------+                                            |
    |  +---- 3 wrong OTPs (blocked 60 s)                                         |
    +--------------------------------- logout ----------------------------------+
```

### Version 2 key and token creation

```
Password --PBKDF2 + salt--> Key 1
                              \
                               +--HKDF--> Session key --HMAC with session id--> key_bind
                              /                                                   |
              OTP + session id                                                    v
                                                    JWT: header + payload (..., key_bind) + RS256 signature
```

## Repository Structure

```
DemoProjectCopy/                    (Version 2)
|
|-- DemoProject/                    server project
|   |-- Program.cs                  server, authentication, JWT, OTP, kiosk, PAM
|   |-- DemoProject.csproj
|   |-- appsettings.json            settings (not committed; use appsettings.example.json)
|   |-- wwwroot/
|   |   |-- index.html              laptop login page
|   |   |-- otp.html                OTP entry page
|   |   |-- phone.html              phone login page
|   |-- security-data/              created at runtime (keys and OTP state)
|
|-- OTPwindow/                      WPF popup (Windows only)
|
|-- *.sln                           Visual Studio solution
|-- .gitignore
|-- README.md
```

Keep the page names in lowercase. Linux treats capital letters as part of a file name, so `Index.html` is not found when the server asks for `index.html`.

## How the Application Works

1. The program starts. On Windows it starts the WPF popup. On Linux it starts the kiosk browser and a watchdog.
2. The user enters the system password on the login page. The operating system checks it.
3. Version 2: a key is derived from the password with PBKDF2 and a new session id is created.
4. A random 6-digit OTP is created and only its HMAC-SHA256 hash is kept.
5. The OTP is sent by email and the 15-second timer starts.
6. The user enters the OTP. The server hashes it and compares the hashes in constant time.
7. If it is wrong, the attempt counter rises. After three wrong OTPs the system is blocked for 60 seconds.
8. If it is correct, the session key is derived with HKDF, the AES-GCM check passes, and the server creates and validates the JWT.
9. The lock opens. The password key and session key are wiped from memory and the event is logged.
10. On logout, the state returns to `Locked` and the old token is rejected.

### Phone login

1. The laptop shows a local address (for example `192.168.1.5:5000`) and a one-time code.
2. The phone, on the same Wi-Fi, opens that address and enters the code.
3. The phone then enters the password and the OTP.
4. Other devices cannot use the laptop-only functions, and the address changes when the Wi-Fi changes, so always use the address shown on the page.

## Requirements

### Hardware

No special hardware is needed. The project was developed and tested on:

| Item | Value |
|---|---|
| Laptop | Dell Inspiron 7559 |
| Processor | Intel Core i7-6700HQ, 2.60 GHz (4 cores, 8 logical processors) |
| RAM | 8 GB |
| Storage | 237 GB (C: drive, NTFS) |
| Network | Wi-Fi (Intel Dual Band Wireless-AC 3165) |
| Phone | Any phone with a browser on the same Wi-Fi (optional) |

For Linux, an Ubuntu virtual machine in Oracle VirtualBox was used: 4096 MB RAM, UEFI boot and a virtual disk (`ubuntu.vdi`). Adapter 1 is set to NAT (internet access) and Adapter 2 to Bridged Adapter on the laptop's Wi-Fi card. With NAT alone, a phone cannot reach the virtual machine, so the Bridged Adapter is needed for phone login.

### Software

| Software | Purpose |
|---|---|
| Windows 10 or 11 | Windows version of the lock |
| Ubuntu 26.04.1 LTS (desktop edition) | Linux version, in a virtual machine |
| Oracle VirtualBox | Running Ubuntu on the Windows laptop |
| .NET 10 SDK | Building and publishing (not needed to run a published build) |
| Visual Studio 2026 (18.10.3) | Editing, building and testing |
| Firefox or Chromium | Full-screen lock window on Linux |
| Gmail account with an App Password | Mail server used to send the OTP |
| Email account of the person who gets the OTP | Receiver address |
| Git and GitHub | Source-code management |

## Getting Started

### 1. Clone the repository

```
git clone https://github.com/Alishbashoukat/OS_Project2.0.git
cd OS_Project2.0
```

### 2. Create `appsettings.json`

Copy `appsettings.example.json` to `appsettings.json` in the server project folder and edit it. See [Configuration](#configuration).

### 3. Set the mail password

The Gmail App Password is read from an environment variable and is never stored in the repository.

Windows (cmd):
```
setx OSLOCK_MAIL_PASSWORD "your-gmail-app-password"
```
Open a new terminal afterwards so the variable is available.

Linux:
```
export OSLOCK_MAIL_PASSWORD="your-gmail-app-password"
```

Gmail needs 2-Step Verification turned on before an App Password can be created.

### 4. First test settings

For the first test use:

```json
"LockMode": false,
"BlockShortcuts": false,
"ShowOtpInConsole": true,
"Mail": { "Enabled": false }
```

The OTP is then shown in the server console and no email is needed. For the final demonstration set `LockMode`, `BlockShortcuts` and `Mail:Enabled` to `true`.

### Which password to type

Use the real login password of the computer. On Windows it is the account password (not the PIN or fingerprint). On Linux it is the password used to log in to Ubuntu.

## Running the Application

### A. On Windows (Visual Studio)

1. Extract the project ZIP into a folder.
2. Open the folder and double-click the solution file (`.sln`). Visual Studio opens.
3. In Solution Explorer, open `DemoProject` and edit `appsettings.json`. Set the testing configuration and save.
4. Set `DemoProject` as the startup project.
5. Choose **Build > Rebuild Solution** and wait for a successful build.
6. Click **Start**. The login page opens. Enter the Windows account password.
7. When the OTP popup appears, enter the code from the email or the console. After the correct OTP, the lock closes.

### A. On Windows (command line)

```
cd DemoProject
dotnet run
```

The server listens on `http://0.0.0.0:5000`. If `OTPwindow.exe` is not found, a message is printed and the server keeps running, which is enough for testing the API.

For a ready-made Windows build, extract the published folder, make sure `DemoProject.exe`, `OTPwindow.exe`, `appsettings.json` and `wwwroot` are present, configure the settings and run `DemoProject.exe`.

### B. On Linux (Ubuntu)

Use Ubuntu Desktop, not Ubuntu Server. Firefox or Chromium must be installed.

1. Copy the ZIP to Ubuntu, extract it, move the folder to Home and rename it `oslock`. Run it from `/home/<your-name>/oslock`, not from a USB drive or shared folder.
2. Open the Ubuntu desktop terminal with `Ctrl+Alt+T`. Do not use SSH, because the lock window needs the desktop screen.
3. Edit the settings, make the file executable, allow the port and start it:

```
cd ~/oslock
nano appsettings.json
chmod +x DemoProject
sudo ufw allow 5000/tcp
./DemoProject
```

The `ufw` line is needed only when the firewall is enabled and phone login is used. The browser opens on the login page. Enter the Ubuntu login password and then the OTP.

When `LockMode` is `true`, the browser runs full screen. To stop the program, press `Ctrl+C` in the terminal. If necessary, switch to a text console with `Ctrl+Alt+F3` and run `pkill -f DemoProject`.

### Verify the server

```
curl http://localhost:5000/api/status
```

```json
{ "stage": "Locked", "otpSecondsLeft": 0, "blockedSeconds": 0 }
```

## Using the Lock Screen

### Laptop login

1. Open the login page (`http://localhost:5000`), or use the popup on Windows.
2. Enter the account name and password.
3. The OTP arrives by email (or appears in the console in demo mode).
4. Enter the OTP within 15 seconds. The screen shows the seconds left.
5. On success the lock opens.

### Phone login

1. On the laptop, choose phone login. It shows an address and a code.
2. On the phone, open the address with `http://` in front. Without it, many phone browsers treat the text as a web search.
3. Enter the code, then the password, then the OTP.

The phone and laptop must be on the same network that allows device-to-device traffic, such as home Wi-Fi or a phone hotspot. Many university networks block this.

### Wrong OTP and blocking

- A wrong OTP shows how many attempts remain.
- After the third wrong OTP, verification is blocked for 60 seconds and a new login is refused until the block ends.

### Emergency exit

Press `Ctrl+Shift+F12` to close the program when something goes wrong during testing (Windows). On Linux, use `Ctrl+Alt+F3` and `pkill -f DemoProject`.

## Backend API

The API uses JSON. Check `Program.cs` for the authoritative list.

| Method | Route | Access | Purpose |
|---|---|---|---|
| GET | `/api/status` | Any | Stage, OTP seconds left, block seconds left |
| GET | `/api/user` | Any | Current operating-system user name |
| GET | `/api/platform` | Any | Whether the kiosk mode is used (Linux) |
| POST | `/api/login` | Laptop only | Check the password and send the OTP |
| POST | `/api/otp/verify` | Laptop only | Verify the OTP and return the JWT |
| POST | `/api/otp/resend` | Laptop only | Send a new OTP |
| GET | `/api/secure` | Bearer token | Protected route; checks the JWT and `key_bind` |
| POST | `/api/lock` | Laptop only | Lock the screen |
| POST | `/api/logout` | Laptop only | Log out and wipe the session keys |
| POST | `/api/phone/start` | Laptop only | Create the phone address and code |
| POST | `/api/phone/login` | Phone | Check the phone code and password |
| POST | `/api/phone/otp` | Phone | Verify the OTP from the phone |

Laptop-only routes refuse requests that do not come from the laptop itself.

### Example: login and verify

```
curl -X POST http://localhost:5000/api/login -H "Content-Type: application/json" -d "{\"username\":\"YourUser\",\"password\":\"YourPassword\"}"

curl -X POST http://localhost:5000/api/otp/verify -H "Content-Type: application/json" -d "{\"code\":\"123456\"}"
```

On success, the second call returns:

```json
{ "success": true, "message": "Unlocked", "token": "<JWT>" }
```

### Example: protected route

```
curl http://localhost:5000/api/secure -H "Authorization: Bearer <JWT>"
```

A valid token for the current session returns `200`. A missing or changed token returns `401`. After logout, the old token returns `401`.

## Configuration

Settings are read from `appsettings.json`.

| Setting | Meaning |
|---|---|
| `LockMode` | `false` = normal window for testing; `true` = full-screen lock |
| `Mail:Enabled` | `true` = send the OTP by email; `false` = demo mode, OTP shown in the console |
| `BlockShortcuts` | `true` = disable selected desktop shortcuts while the lock is active (Linux); `false` = shortcuts work normally |
| `ShowOtpInConsole` | `true` = also print the OTP in the console for testing; `false` = do not print it |
| `Mail:ReceiverEmail` | Email address that receives the OTP |
| `Mail:SenderEmail` | Sender Gmail account |
| `Mail:SmtpHost`, `Mail:SmtpPort` | SMTP server settings (`smtp.gmail.com`, port `587`) |
| `AllowEmergencyExit` | `true` = `Ctrl+Shift+F12` closes the program |
| `OSLOCK_MAIL_PASSWORD` | Environment variable with the Gmail App Password (the real App Password is not included in submitted files) |

The sender and the receiver can be the same email address.

### Example `appsettings.example.json`

```json
{
  "LockMode": false,
  "BlockShortcuts": false,
  "ShowOtpInConsole": true,
  "AllowEmergencyExit": true,
  "Mail": {
    "Enabled": false,
    "SmtpHost": "smtp.gmail.com",
    "SmtpPort": 587,
    "SenderEmail": "you@example.com",
    "ReceiverEmail": "you@example.com"
  }
}
```

### Version 2 values

| Item | Value |
|---|---|
| OTP lifetime | 15 seconds |
| OTP attempts | 3, then a 60-second block |
| Wrong password attempts | 5, then a 60-second block |
| JWT lifetime | 15 minutes |
| PBKDF2 iterations | 600,000 |
| `security-data` folder | Created next to the program. Holds `jwt-private.pem` (private key), `otp-hmac.key` (hash key) and `otp_state.json` (failed attempts and block time). Never upload it to GitHub. |
| Log location | Windows: `login_log.txt` in the project folder. Ubuntu: `~/oslock-logs/login_log.txt` |

Testing values: `LockMode=false`, `BlockShortcuts=false`, `ShowOtpInConsole=true`, `Mail:Enabled=false`. For the final demonstration, set `LockMode`, `BlockShortcuts` and `Mail:Enabled` to `true`.

## Windows and Linux Support

| Feature | Windows | Linux |
|---|---|---|
| Password check | `LogonUser` (`advapi32.dll`) | PAM (`libpam`) |
| Lock window | WPF popup (`OTPwindow`) | Full-screen kiosk browser |
| Server, API and pages | Same code | Same code |
| OTP hash, JWT, session key | Same code | Same code |
| Shortcut blocking | Not used | Selected desktop shortcuts through `gsettings` |
| Watchdog | Not used | Restarts the kiosk while locked |
| Log location | Project folder | `~/oslock-logs` |

One `Program.cs` chooses `LogonUser` or PAM according to the operating system. The Linux version was tested on Ubuntu 26.04.1 in VirtualBox. Behaviour on other distributions or desktops is not guaranteed.

## Build and Publish

### Build

```
dotnet build -c Release
```

### Publish for Linux

Run this on Windows. Check that the output has `DemoProject` (no `.exe`) and a `wwwroot` folder with three lowercase pages. Delete `security-data` and `login_log.txt` from it, zip it, extract it on Ubuntu into a new folder, then run `chmod +x DemoProject` and `./DemoProject`.

```
cd DemoProjectCopy\DemoProject
dotnet publish -c Release -r linux-x64 --self-contained -o publish-linux-v2
```

A ZIP made on Windows loses the permission to run, so the `chmod +x` step on Linux is needed.

### Publish for Windows

```
dotnet publish -c Release -r win-x64 --self-contained -o publish-windows
```

## Testing

Use two windows: window 1 runs the server and window 2 runs the tests. Replace `YOUR_USERNAME` with your account name. The password is typed when asked and is never written in a command. Before the block tests, stop the server and delete `security-data\otp_state.json` (Ubuntu: `rm security-data/otp_state.json`). Do not delete the key files.

### Windows (Command Prompt)

Start the server in window 1:

```
taskkill /IM DemoProject.exe /F
cd C:\Users\dell\OneDrive\Desktop\DemoProjectCopy\DemoProject
del login_log.txt
dotnet run
```

| Test | Expected result |
|---|---|
| W1. Status | Stage `Locked`, `otpSecondsLeft` 0, `blockedSeconds` 0 |
| W2. Wrong password | "Incorrect password." |
| W3. Password, OTP and JWT | "Unlocked" and a long token (type the OTP within 15 seconds) |
| W4. Decode the JWT | `alg` RS256 and the claims `name`, `session_id`, `login_method`, `key_bind`, `jti`, `iss`, `aud`, `exp` |
| W5. Valid token on the protected route | `success: true` |
| W6. No token, then a changed token | Each prints `401` |
| W7. Logout | The old token then prints `401` |
| W8. 15-second countdown | Stage `OtpPending` and `otpSecondsLeft` 15 or less |
| W9. OTP expired | "OTP expired. Request a new code." |
| W10. Three wrong OTPs | "2 attempts remaining", "1 attempts remaining", then the 60-second block |
| W11. Login while blocked | A message that the system is blocked and to wait N seconds |
| W12. Restart while blocked | `blockedSeconds` is still above 0 |
| W13. OTP stored only as a hash | Hash lines in the code, the three files in `security-data`, a state file with counters and a block time only, no `OTP=` in the log |
| W14. Events logged | Log lines for `PASSWORD_OK`, `OTP_VERIFIED`, `JWT_VALIDATED`, `OTP_TEMPORARILY_BLOCKED` |
| W15. Windows checks the password | `LogonUser (advapi32.dll)` found in `Program.cs` |
| W16. Page names and packages | Three lowercase pages and the package list with versions |

Example (W1):

```
powershell -NoProfile -Command "Invoke-RestMethod -Uri 'http://localhost:5000/api/status' | ConvertTo-Json"
```

### Ubuntu (Terminal)

Start the server in Terminal 1, then open Terminal 2 with `Ctrl+Alt+T`:

```
pkill -f DemoProject
cd ~/oslock
chmod +x DemoProject
rm -f ~/oslock-logs/login_log.txt
./DemoProject
```

| Test | Expected result |
|---|---|
| U1. Status | Stage `Locked` |
| U2. Wrong password (PAM) | "Incorrect password." |
| U3. Password, OTP and JWT | "Unlocked" and a token |
| U4. Decode the JWT | RS256 and the claims |
| U5. Valid, missing and tampered token | 200, 401, 401 |
| U6. Logout | 401 afterwards |
| U7. Countdown, then expiry | `otpSecondsLeft` 15 or less, then "OTP expired" |
| U8. Three wrong OTPs | Two warnings, then the 60-second block; `blockedSeconds` above 0 |
| U9. Block survives a restart | `blockedSeconds` still above 0 |
| U10. Only the hash is stored | `jwt-private.pem` with `-rw-------` permissions, a state file with counters only, 0 matches for `OTP=` in the log |
| U11. Events logged | Log lines for each event |
| U12. System facts | Ubuntu 26.04.1, the PAM library, three lowercase pages |
| U13. Lock and watchdog | With `LockMode` true, from a text console (`Ctrl+Alt+F3`): the lock browser runs, is closed, then comes back |

Example (U1):

```
curl -s http://localhost:5000/api/status; echo
```

### Checking that the OTP is hashed

After a login, look in the `security-data` folder and in the log. Only counters, a block time and keys are stored. The OTP itself is never written to disk or to the log.

## Security and Permissions

- Never commit `appsettings.json`, the Gmail App Password, `security-data/` or `login_log.txt` to a public repository.
- If an App Password was ever committed or shared, revoke it in your Google account and create a new one. Removing the file later does not remove it from Git history.
- Keep the App Password in the `OSLOCK_MAIL_PASSWORD` environment variable.
- Laptop-only routes are limited to the laptop itself.
- The server listens on all network interfaces so a phone can reach it. Use it only on networks you trust.
- The password key, session key and OTP hash are wiped from memory on logout and after a block.
- The server runs as a normal user. The login flow does not need administrator rights.
- Use `LockMode=false` and `AllowEmergencyExit=true` until you have tested a way to exit.

## Troubleshooting

### Login page returns 404 on Linux

Two common causes:

- The page files are named `Index.html` and `Phone.html`. Linux treats capital letters as part of the name, so rename them to lowercase.
- The published build has no `wwwroot` folder. Check the folder after every publish.

### `./DemoProject: Permission denied`

A ZIP made on Windows loses the permission to run. Run `chmod +x DemoProject`.

### `./DemoProject: No such file or directory`

You are in the wrong folder, or the files are inside a subfolder after unzipping. Use `ls` to find the file.

### Build fails because a file is locked

An older server process is still running. Stop it and build again:

```
taskkill /IM DemoProject.exe /F
taskkill /IM OTPwindow.exe /F
```

### `[POPUP] OTPwindow.exe not found`

The Windows popup project has not been built. This is harmless for testing the API.

### Email fails with `SmtpException`

- Gmail needs 2-Step Verification, an App Password, the correct host and port, and a correct clock on the virtual machine.
- The network may block SMTP port 587, which is common on university networks. Use a mobile hotspot, or switch to demo mode with `Mail:Enabled=false`.
- Make sure `OSLOCK_MAIL_PASSWORD` is set in the same terminal that starts the server.

### "OTP expired"

The OTP is valid for only 15 seconds after the email is sent. Request a new code and enter it quickly. For testing, use demo mode so the code appears in the console immediately.

### The phone cannot open the address

- Type `http://` before the address. Without it, the browser may treat the text as a search.
- Phone and laptop must be on the same network. Turn mobile data off on the phone.
- Allow port 5000 in Windows Firewall (run as Administrator):
  ```
  netsh advfirewall firewall add rule name="OSLock5000" dir=in action=allow protocol=TCP localport=5000 profile=any
  ```
- If it still does not open, the Wi-Fi may block device-to-device traffic. Use a phone hotspot and connect the laptop to it.
- On the virtual machine, a phone cannot reach Ubuntu with NAT alone. Add a Bridged Adapter and open port 5000 with `ufw`.

### Locked out while testing

In lock mode, shortcuts are blocked. Use `LockMode=false` for testing. On Linux, switch to a text console with `Ctrl+Alt+F3` and run `pkill -f DemoProject`.

## Challenges We Faced

1. **404 on Linux.** Files were named `Index.html` and `Phone.html`. We renamed them to lowercase.
2. **Missing `wwwroot` after publishing.** One build had no `wwwroot`, so the server had no pages. We checked the folder after every publish.
3. **Permission denied.** A ZIP made on Windows loses the permission to run, and the file also had setuid and setgid flags. We fixed it with `chmod` and `chown`.
4. **SMTP errors.** Gmail needs 2-Step Verification, an App Password, the correct host and port, and a correct clock on the virtual machine.
5. **Virtual machine network.** With NAT alone, a phone could not reach Ubuntu. We added a Bridged Adapter and opened port 5000 with `ufw`.
6. **Locking ourselves out.** In lock mode, shortcuts are blocked. We used `LockMode=false` for testing and learned the emergency exit.
7. **Secrets on GitHub.** `appsettings.json` was committed early with the App Password. We added it to `.gitignore` and created a new App Password.
8. **Old and new builds mixed.** Similar ZIP names caused confusion. We checked the dates and extracted into a fresh folder each time.
9. **Build blocked by a running program.** Windows would not overwrite the running `DemoProject.exe`. We used `taskkill` before building.
10. **15-second OTP timing.** We started the timer after the email is sent and added a demo mode that shows the OTP in the console.
11. **OTP in the log.** Version 1 logged the OTP. Version 2 removed it and stores only a hash.
12. **One code for two systems.** One `Program.cs` chooses `LogonUser` or PAM according to the operating system.

## Scope and Limitations

This is an application-level lock. It runs on top of the operating system and does not replace the real login screen. It is made for one purpose, two-factor unlocking, and is not a complete security product.

- Because it is application-level, a determined user may still get around it with keys handled by the desktop itself, such as the Super key, `Alt+Tab` or `Ctrl+Alt+F3` (switching to a text console on Linux). A lock that cannot be bypassed would have to be built inside the operating system's own login, for example as a PAM module on Linux or a credential provider on Windows.
- The server handles one login session at a time. The OTP attempt counter and the block are global, not per user.
- The OTP is delivered by email, so it depends on SMTP access and a working network.
- The server uses HTTP, not HTTPS. On a local network, the password sent from a phone is not encrypted in transit.
- The JWT mainly protects the `/api/secure` route and shows the signing and session-binding design. The lock itself is released by the server state.
- The RSA key and OTP key are stored as files on the local disk.
- Tests are manual. There are no automated unit tests yet.
- Linux features were tested on Ubuntu with GNOME in a virtual machine. Shortcut blocking relies on `gsettings`.

## Future Improvements

These are ideas for further work, not features that exist today:

- A PAM module on Linux or a credential provider on Windows, so the lock cannot be bypassed.
- HTTPS for the server and for phone login.
- Per-user attempt counters and multiple sessions.
- Settings for the OTP lifetime and the block time in `appsettings.json`.
- Automated unit and integration tests.
- Optional authenticator-app codes (TOTP) as an alternative to email.
- A refresh and revocation list for JWTs.
- Encrypted storage for the key files.

## References

1. Microsoft, "Windows Hello for Business Overview," Microsoft Learn. <https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/>
2. D. M'Raihi et al., "TOTP: Time-Based One-Time Password Algorithm," RFC 6238, IETF, 2011. <https://www.rfc-editor.org/rfc/rfc6238>
3. Linux-PAM Project, "The Linux-PAM Application Developers' Guide." <http://www.linux-pam.org/Linux-PAM-html/Linux-PAM_ADG.html>
4. P. Grassi et al., "Digital Identity Guidelines: Authentication and Lifecycle Management," NIST SP 800-63B. <https://pages.nist.gov/800-63-3/sp800-63b.html>
5. J. Klensin, "Simple Mail Transfer Protocol," RFC 5321, IETF, 2008. <https://www.rfc-editor.org/rfc/rfc5321>
6. Microsoft, "System.Net.Mail Namespace," Microsoft Learn. <https://learn.microsoft.com/en-us/dotnet/api/system.net.mail>
7. Microsoft, "Kestrel Web Server in ASP.NET Core," Microsoft Learn. <https://learn.microsoft.com/en-us/aspnet/core/fundamentals/servers/kestrel>
8. Microsoft, "RandomNumberGenerator Class," Microsoft Learn. <https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.randomnumbergenerator>
9. Microsoft, "Process Class," Microsoft Learn. <https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.process>
10. Microsoft, "Windows Presentation Foundation Documentation," Microsoft Learn. <https://learn.microsoft.com/en-us/dotnet/desktop/wpf/>
11. Microsoft, "LogonUser Function," Microsoft Learn. <https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonusera>
12. Microsoft, ".NET Application Publishing Overview," Microsoft Learn. <https://learn.microsoft.com/en-us/dotnet/core/deploying/>
13. M. Jones, J. Bradley and N. Sakimura, "JSON Web Token (JWT)," RFC 7519, IETF, 2015. <https://www.rfc-editor.org/rfc/rfc7519>
14. M. Jones, "JSON Web Algorithms (JWA)," RFC 7518, IETF, 2015. <https://www.rfc-editor.org/rfc/rfc7518>; Microsoft, "RSA Class," Microsoft Learn. <https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.rsa>
15. H. Krawczyk, M. Bellare and R. Canetti, "HMAC: Keyed-Hashing for Message Authentication," RFC 2104, IETF, 1997. <https://www.rfc-editor.org/rfc/rfc2104>
16. K. Moriarty, B. Kaliski and A. Rusch, "PKCS #5: Password-Based Cryptography Specification Version 2.1," RFC 8018, IETF, 2017. <https://www.rfc-editor.org/rfc/rfc8018>
17. H. Krawczyk and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)," RFC 5869, IETF, 2010. <https://www.rfc-editor.org/rfc/rfc5869>
18. Microsoft, "AesGcm Class," Microsoft Learn. <https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aesgcm>
19. Microsoft, "JwtSecurityTokenHandler Class," Microsoft Learn. <https://learn.microsoft.com/en-us/dotnet/api/system.identitymodel.tokens.jwt.jwtsecuritytokenhandler>

## License

No license has been specified. Add a `LICENSE` file to the repository before granting others explicit permission to reuse, modify or distribute the project.

## Project Information

| Field | Value |
|---|---|
| Project | Two-Factor Lock Screen with Email OTP for Windows and Linux |
| Course | Operating System Project |
| Language and framework | C#, .NET 10, ASP.NET Core |
| Platforms | Windows and Linux |
| Project Leader | Alishba Shoukat (BSE-24F-031) |
| Student 2 | Qazi Taha (BSE-24F-039) |
| Program | BS Software Engineering, Section SE-5A |
| Assigned by | Asif Irshad |
| University | Sindh Madressatul Islam University (SMIU), Department of Computer Science |
| Submission date | 10 December 2026 |
| Version 1 repository | <https://github.com/Alishbashoukat/OSproject> |
| Version 2 repository | <https://github.com/Alishbashoukat/OS_Project2.0> |

### Team responsibilities

**Alishba Shoukat:** research on authentication, PAM and the Windows logon function; ASP.NET Core server, password check and OTP logic; email sending, receiver email setting and log file; Linux version, kiosk lock and testing on the Ubuntu virtual machine.

**Qazi Taha:** design of the login, OTP and phone pages; WPF popup for Windows; testing, screenshots, report and presentation.

Both members took part in requirement gathering, integration, testing and documentation.
