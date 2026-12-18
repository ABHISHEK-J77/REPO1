# SQLite Login & Registration App

A simple login and registration web application built with Node.js, Express, SQLite (`better-sqlite3`), `bcryptjs` for password hashing, `nodemailer` for email verification codes, and a plain HTML, CSS, and JavaScript frontend.

## Project Structure

```text
.
├── server.js          # Express server, SQLite setup, verification code & auth API routes
├── public/
│   └── index.html     # Plain HTML, CSS, and JavaScript frontend
├── package.json       # Project metadata, dependencies, and scripts
├── .gitignore         # Ignores node_modules, logs, env files, and SQLite DB files
└── README.md          # Setup and usage instructions
```

## Features

- **2-Step Registration with Verification Code**: Entering name, email, and password generates a 6-digit verification code (valid for 10 minutes) that must be verified before creating the account.
- **Email Delivery (`nodemailer`)**: Sends real verification emails when `SMTP_HOST`, `SMTP_USER`, and `SMTP_PASS` are configured in `.env`. When SMTP is not configured, logs the code to the server console and shows a local test preview so you can test end-to-end.
- **SQLite Persistence**: Verified users, pending registrations, and sessions are stored locally in `users.db` via `better-sqlite3`.
- **Password Hashing**: Passwords are hashed using `bcryptjs` (`bcrypt.hash`) before storing; plain-text passwords are never saved.
- **Login**: Verifies email and password against the stored hash using `bcrypt.compare`.
- **Authenticated View**: Displays `Welcome, <name>` with a `Logout` button and persists across page refreshes.
- **Validation & Error Messages**: Clear feedback for empty fields, invalid email format, short passwords, invalid/expired verification codes, already registered emails, and incorrect passwords.

## Installation & Running

1. Install dependencies:

```bash
npm install
```

2. (Optional) Configure SMTP in `.env` based on `.env.example` if you want to deliver verification codes to real email inboxes.

3. Start the server:

```bash
npm start
```

Or run directly with Node:

```bash
node server.js
```

4. Open your browser at:

```text
http://localhost:3000
```
