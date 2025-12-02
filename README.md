# Authentication Study Demo

A TypeScript-based authentication study platform demonstrating various authentication mechanisms including passkeys, TOTP, and password-based authentication.

## Project Overview

This project implements an authentication server with support for:
- **Passkey Authentication** (WebAuthn)
- **TOTP (Time-based One-Time Password)** Authentication
- **Password** Authentication
- **Security Testing** (Credential Stuffing Attacks)

## Installation

### Prerequisites
- Node.js 18+ (tested with v22.13.0)
- npm 9+

### Setup

1. Clone the repository:
```bash
git clone git@github.com:adithhari/authentication_study.git
cd Experiment
```

2. Install dependencies:
```bash
npm install
```

## Available Scripts

All scripts are defined in `package.json` and can be run using `npm run <script>`:

### Development & Build
- **`npm run dev`** - Start the development server with hot-reload
  - Runs: `ts-node src/server.ts`
  - Use this during development for immediate feedback

- **`npm run build`** - Compile TypeScript to JavaScript
  - Runs: `tsc`
  - Generates compiled files in the `dist/` directory

- **`npm start`** - Run the compiled server
  - Runs: `node dist/server.js`
  - Use after building for production

### Database & Testing

- **`npm run seed`** - Seed the database with test users
  - Runs: `ts-node scripts/seed_users.ts`
  - Creates 100 test users in `study.db`
  - Run this first to initialize the database

- **`npm run attack`** - Run credential stuffing attack simulation
  - Runs: `ts-node scripts/run_credential_stuffing.ts`
  - Used for security testing and metrics collection

- **`npm run export`** - Export metrics to a file
  - Runs: `ts-node scripts/export_metrics.ts`
  - Generates reports from collected authentication metrics

## Project Structure

```
├── src/
│   ├── server.ts          # Main Express server
│   ├── db.ts              # Database configuration
│   ├── logging.ts         # Logging utilities
│   └── auth/
│       ├── passkey.ts     # WebAuthn/Passkey authentication
│       ├── password.ts    # Password-based authentication
│       └── totp.ts        # TOTP authentication
├── scripts/
│   ├── seed_users.ts      # Database seeding script
│   ├── run_credential_stuffing.ts  # Attack simulation
│   └── export_metrics.ts  # Metrics export script
├── public/                # Static HTML files
│   ├── index.html
│   ├── passkey.html
│   ├── password.html
│   ├── totp.html
│   └── phishing.html
├── package.json
├── tsconfig.json
└── study.db              # SQLite database
```

## Dependencies

### Runtime Dependencies
- **@simplewebauthn/browser** - Client-side WebAuthn library
- **@simplewebauthn/server** - Server-side WebAuthn operations
- **bcrypt** - Password hashing
- **better-sqlite3** - Lightweight SQLite3 database
- **express** - Web framework
- **speakeasy** - TOTP generation and verification

### Development Dependencies
- **typescript** - TypeScript compiler
- **ts-node** - Run TypeScript directly
- **@types/** - Type definitions for libraries

## Quick Start Guide

1. **Initialize the database:**
   ```bash
   npm run seed
   ```

2. **Start the development server:**
   ```bash
   npm run dev
   ```

3. **Build for production:**
   ```bash
   npm run build
   ```

4. **Run the production build:**
   ```bash
   npm start
   ```

5. **Test authentication mechanisms:**
   - Navigate to `http://localhost:PORT` in your browser
   - Test different authentication methods:
     - Passkeys: `/passkey.html`
     - TOTP: `/totp.html`
     - Password: `/password.html`

6. **Run security tests:**
   ```bash
   npm run attack
   npm run export
   ```

## Configuration

- **Database**: SQLite3 (`study.db`)
- **Server Port**: Check `src/server.ts` for port configuration
- **TypeScript Config**: See `tsconfig.json`

## License

MIT

## Notes

- The `study.db` file is generated automatically during seeding
- Use `npm run seed` before any testing to ensure test users exist
- For development, use `npm run dev` for automatic TypeScript compilation
