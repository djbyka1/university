# Kenya University Learning Portal

A lightweight learning management system for Kenya University with a browser interface, a Node.js entry point and a PowerShell application server. It runs locally on Windows or on a Windows VPS. Encrypted application state is persisted in SQLite; uploaded files are stored separately.

## Run it

To run through Node.js, install Node.js 22.5 or newer and start the app from this folder:

```powershell
npm install
npm start
```

Run `npm install` once before using either server mode; its postinstall step prepares the local PDF-generation asset. SQLite stores the encrypted application-state payload under `database\portal.sqlite3`; an existing `data.json` is migrated on first startup and retained as an encrypted legacy copy. The audit signing key is separately protected in the database folder.

The Node.js server listens at [http://localhost:8080](http://localhost:8080) by default and proxies requests to the existing PowerShell application backend. Windows PowerShell must be available on `PATH`. Set `PORT` to change the Node.js port, `HOST` to change its bind address, and `LMS_BACKEND_PORT` to change the backend port. The Node.js server binds to `127.0.0.1` by default; only expose it on a network behind a trusted HTTPS reverse proxy.

To run the PowerShell server directly instead (the process-scoped policy flag does not change your machine settings), use:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\server.ps1
```

Then open [http://localhost:8080](http://localhost:8080). To use another port, run `.\server.ps1 -Port 8090`. Node.js 22.5 or newer must be installed for SQLite storage. Add `-DisableRegistration` to the server command to close learner self-registration.

When running a fresh local copy, the initial administrator account is **admin** / **macdo777**; replace it immediately with a password of at least 12 characters. Existing accounts are required to choose a new password the first time after the security upgrade. New lecturer accounts must also replace their temporary passwords at first sign-in. Administrators can add lecturers, view learner totals, and delete learners; learners may register themselves when registration is enabled. Lecturers create and manage their own courses.

An administrator who is signed in can change their password using **Change password** in the top bar. If the current password is unavailable, use the reset procedure below while the server is stopped.

Learners request access from the course catalogue; the course lecturer verifies requests from the lecturer dashboard. Within a course, lecturers can publish assignments and announcements/events, manage reusable question banks, grade submissions, and download the unified gradebook as a PDF. Learner assignment submissions currently support text up to 20,000 characters. CAT and assignment category averages are equally weighted in the overall gradebook percentage.

Accounts can enable authenticator-app MFA from the top bar. Add the displayed secret to a TOTP-compatible authenticator and verify a six-digit code to finish setup. Disabling MFA requires both the account password and a valid authenticator code. Keep access to the authenticator while MFA is enabled.

## Reset the administrator password

If you forget the administrator password, stop the portal server and run this command from the same Windows account that runs the portal:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\server.ps1 -ResetAdminPassword
```

Enter and confirm the new password at the PowerShell prompts. The reset changes only the admin password, preserves learner/course data, and requires the admin to choose a new password after signing in. The command refuses to reset while a server is listening on the selected port. If you use a custom port or storage location, pass `-Port` or `-StoragePath` to the command.

## Included features

- Learner registration and sign-in; learners request course access and the course lecturer verifies each enrollment.
- Lecturer course creation, learner counts, topic/subtopic organization, written notes, file/video uploads and external learning links.
- Topic-specific discussion forums.
- Timed online CATs with a mix of multiple-choice and typed-answer questions, automatic grading, and configurable immediate or deferred mark release.
- Reusable lecturer-owned question banks, randomized question selection and shuffled question/choice order for CAT attempts.
- Coursework assignments with due dates, learner submissions, lecturer rubrics, grades and feedback.
- Course announcements, calendar events, upcoming learner reminders and deadline views.
- A unified lecturer gradebook combining CAT and graded-assignment averages, with PDF downloads.
- CAT integrity flags for copying/cutting question text, pasting into an assessment, browser-reported Print Screen key events, and pasted images. Flagged attempts are saved, automatically submitted, and signed out; course lecturers can review learner names and event times under course results.
- Lecturer-approved, one-use CAT redo attempts for individual learners flagged during an assessment.
- Per-CAT learner rosters with names, registration numbers, marks, PDF downloads and CSV exports.
- PDF downloads for written course notes.
- Administrator dashboard for lecturer creation, learner totals, and learner deletion.
- Optional authenticator-app MFA for administrator, lecturer and learner accounts.
- An administrator-visible, HMAC-chained audit log for sign-ins and important account, enrollment and academic actions.
- Keyboard navigation, screen-reader status announcements, responsive layouts, reduced-motion support and an optional low-data mode that prevents automatic video metadata loading.

Passwords are stored as salted PBKDF2 hashes. On Windows, SQLite state, its audit signing key, and new uploads are encrypted with DPAPI for the Windows account running the server, and sensitive files get private NTFS permissions. Existing plaintext local data is encrypted when the upgraded Windows server starts; existing learner/lecturer accounts must reset their passwords. Backups made by `backup.ps1` are Windows-only and encrypted for the Windows account that runs the script. They include the separately protected audit signing key so a restored audit history can be verified; restore under the same Windows account used to create the backup.

Sessions expire after eight hours. Login attempts are throttled. The app sets restrictive browser security headers and makes no third-party font requests. For HTTPS deployments, the reverse proxy handles TLS and the app uses Secure, HttpOnly, SameSite cookies:

Web browsers cannot reliably detect screenshots captured by operating-system tools, external devices, or browser APIs that do not deliver a Print Screen key event. The portal records only signals it receives and does not treat ordinary tab switching or window focus changes as evidence. Learner deletion permanently removes that learner's enrollments, marks, discussions, integrity flags, redo approvals, and sessions.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\server.ps1 -SecureCookies
```

## Permanent Windows VPS deployment

The deployment files are in `deploy\`. Use a Windows VPS provider account and a domain name that you control. On the VPS:

1. Point the domain's DNS A record to the VPS IPv4 address. Allow inbound TCP ports 80 and 443 in the provider firewall/security group.
2. Copy the application source and `deploy\` folder to the VPS. Do not copy the live local `data.json` or `uploads\`; DPAPI data is bound to the Windows account that encrypted it.
3. Open an elevated PowerShell window and run:

   ```powershell
   .\deploy\install-windows-vps.ps1 -Domain "learn.example.edu"
   ```

4. Save the one-time random administrator password printed by the installer in an approved password manager. Sign in over HTTPS and set a new password immediately.

The installer provisions Node.js when needed, the app as a Local Service startup task, Caddy as the HTTPS reverse-proxy Windows service, Windows Firewall rules, and a daily encrypted SQLite backup task with 30-day retention. It generates a unique bootstrap admin password, deletes its temporary password file after first start, enables learner self-registration, and leaves app files read-only to the app account. Administrators add lecturer accounts; learners create their own accounts. To close registration later, add `-DisableRegistration` to the portal task's server arguments in Task Scheduler. Check the VPS provider's disk-encryption options and enable BitLocker or provider-managed encryption where supported; keep independent off-machine backups and test restores.

**Existing live learner/course records are deliberately not copied by the installer.** The current local server now encrypts them with DPAPI on this computer; no records have been copied to a VPS. A secure migration to the VPS needs a dedicated, password-encrypted transfer process; do not copy the local DPAPI files directly or send student records over email. Provide the VPS provider and domain before proceeding with remote deployment/migration.
