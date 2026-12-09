# Building Management Website

Flask + SQLite building management application with role-based access, private password setup, and a responsive left navigation sidebar.

## Included features
- Main Admin (Ovi), Landlord (Maksuda), individual Owner accounts, and individual Tenant accounts.
- Argon2 password hashing; plaintext passwords are never stored or retrievable by Admin.
- First sign-in requires each account holder to set a private password (minimum 12 characters).
- Users can change their password later from **Account & Password**.
- Visible **Sign out** action in the left sidebar; sign out clears the session and returns to Sign in.
- 14 flats with BDT 2,500 monthly service charge defaults.
- Shared service-charge status; owners can update only their assigned flat(s); tenants have view-only access.
- Shared building financial summaries for non-tenant accounts; income/expense ledger and monthly/yearly calculations.
- Notice board, tenant records, complaints/issues, Admin flat assignment, and activity log.
- Tenant accounts are created by a landlord/Admin from Tenant Management. Tenants see their assigned flat's service-charge information and can submit/view their own complaints.
- Responsive left sidebar with role-appropriate navigation.

## Agreed initial owner-to-flat mapping
- `maksuda`: 2A, 2B, 4A, 4B, 6A, 6B
- `owner2`: 3A
- `owner3`: 3B
- `owner4`: 5A
- `owner5`: 5B
- `owner6`: 7A
- `owner7`: 7B
- `owner8`: 8A
- `owner9`: 8B

Maksuda's owner-occupied flat is not assumed; set its occupancy in Admin after confirming which flat she lives in. The remaining five can be marked Tenant when confirmed.

## Run on Windows PowerShell
1. Extract the ZIP.
2. Open PowerShell inside the `building_management_project` folder.
3. Create and activate a virtual environment if needed:
   ```powershell
   py -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
4. Install requirements:
   ```powershell
   python -m pip install -r requirements.txt
   ```
5. **If you already have a `building.db`, back it up before updating the project.** Copy your existing database into this project's folder as `building.db`. Do not delete it.
6. Initialize/migrate safely:
   ```powershell
   flask --app app init-db
   ```
   This command creates missing demo accounts/flats and applies the agreed owner-flat mapping. It does not delete existing users, password hashes, charges, tenant records, notices, or ledger entries. Existing passwords are not overwritten.
7. Start the website:
   ```powershell
   flask --app app run
   ```
8. Open `http://127.0.0.1:5000`.

## Initial demo owner/admin accounts
These are temporary passwords used only when the account is first created by `init-db`. Existing account passwords are deliberately not reset by rerunning initialization.

| Account | Username | Temporary password | Assigned flat(s) |
|---|---|---|---|
| Main Admin | `ovi` | `ChangeThisAdmin123!` | All (Admin role) |
| Landlord | `maksuda` | `ChangeThisMaksuda123!` | 2A, 2B, 4A, 4B, 6A, 6B |
| Owner 2 | `owner2` | `ChangeOwner2123!` | 3A |
| Owner 3 | `owner3` | `ChangeOwner3123!` | 3B |
| Owner 4 | `owner4` | `ChangeOwner4123!` | 5A |
| Owner 5 | `owner5` | `ChangeOwner5123!` | 5B |
| Owner 6 | `owner6` | `ChangeOwner6123!` | 7A |
| Owner 7 | `owner7` | `ChangeOwner7123!` | 7B |
| Owner 8 | `owner8` | `ChangeOwner8123!` | 8A |
| Owner 9 | `owner9` | `ChangeOwner9123!` | 8B |

At first sign-in, each user must create a new private password. Share temporary passwords privately. Admin cannot see passwords chosen by users. If an account already existed before this version, its password remains unchanged; use Forgot Password (local reset URL is printed in the server terminal) if it is unknown.

## Creating tenant logins
A landlord or Admin opens **Tenant Management**, enters the tenant's details, a unique username, and a temporary password of at least 12 characters. The tenant signs in with those credentials and must create a private password on first sign-in. A tenant account is limited to its assigned flat's service-charge details and its own complaint history; it cannot update payments or access building finances/tenant records.

## Security and production limitations
- Argon2 hashes are stored; original passwords cannot be viewed.
- Local password recovery prints a reset link to the server console. This is development-only. Configure verified email/SMS delivery before production.
- This is an MVP scaffold, not a security-audited production system. Do not expose it to the public internet before hardening.
- Before deployment, add CSRF protection, HTTPS, rate limiting, secure cookie settings, email/SMS verification, backups, and a production WSGI server.
- Expense receipt uploads, PDF/Excel exports, notice attachments, scheduled notifications, and full tenant edit/delete UI are not implemented in this source package.
- `OPENING_BALANCE` environment variable sets the opening balance in BDT (defaults to 0).

## Accounting logic
- Unpaid service charge is shown as outstanding, not counted as collected income.
- Ledger balance = opening balance + recorded income - recorded expenses.
- Service-charge collections are shown separately from the income ledger to avoid double counting.
