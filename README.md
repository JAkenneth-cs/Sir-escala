# Greenfield University — Dummy Enrollment System (Local Test App)

A working dummy **School Enrollment Portal** built with **Node.js + SQLite (`enrollment.db`)** for local security controls testing (Authentication, Role & Permission Matrix / RBAC, SQL Injection vs. Parameterized Queries, Encryption at Rest, Grade Integrity Seals, Rate Limiting, and Audit Logs).

> **Ethics Rule:** Bound strictly to `127.0.0.1` (localhost). Test attacks only on your own local dummy system — never on real school or public systems.

---

## Start the System

```powershell
npm start
```
Then open **http://127.0.0.1:3000** in your browser.

---

## Test Accounts

| Role | Username | Password | Default Portal Modules |
| :--- | :--- | :--- | :--- |
| **Student** | `student` | `student123` | Course Catalog, My Enrollment, My Grades |
| **Student 2** | `ana` | `ana123` | Course Catalog, My Enrollment, My Grades |
| **Instructor** | `instructor` | `inst123` | Course Catalog, Class Roster, Submit Grades |
| **Registrar** | `registrar` | `reg123` | Course Catalog, Class Roster, Enrollment Approvals, Student Master Records |
| **Admin** | `admin` | `admin123` | Course Catalog, User Accounts, Role & Permission Matrix, Audit Logs |

---

## Things You Can Test Manually

### 1. Real Enrollment Workflow Across Roles
> **SQL Query Mode:** **Parameterized** (green) *(works in either mode, though Parameterized uses secure `scrypt` password verification).*

1. Log in as `student` / `student123` → go to **My Enrollment** → enroll in `IT204`. Notice its status is `Pending`.
2. Log out, then log in as `registrar` / `reg123` → go to **Enrollment Approvals** → click **Approve** on Juan's `IT204` registration.
3. Log out, then log in as `instructor` / `inst123` → go to **Submit Grades** → enter midterm/final grades for Juan's `IT204` and click **Save Grade**.
4. Log back in as `student` → go to **My Grades** → see the verified grade (`Verified` HMAC seal).

### 2. Authentication (`401`) vs. Role Authorization (`403`)
> **SQL Query Mode:** **Parameterized** (green) *(works in either mode).*

- While logged in as `student`, manually change the browser URL hash to restricted pages:
  - `http://127.0.0.1:3000/#/grades` (Instructor only) → **`403 Forbidden — Access Denied`**
  - `http://127.0.0.1:3000/#/approvals` (Registrar only) → **`403 Forbidden — Access Denied`**
  - `http://127.0.0.1:3000/#/admin/users` or `#/admin/audit-logs` (Admin only) → **`403 Forbidden — Access Denied`**
- Log in as `admin` / `admin123` → open **Role & Permission Matrix** (`#/admin/permissions`) to inspect or toggle role permissions live, and check **Audit Logs** (`#/admin/audit-logs`) to see every `403_FORBIDDEN` attempt recorded.

### 3. SQL Injection vs. Parameterized Queries
Look at the small floating bar in the **bottom-right corner** (`SQL Query Mode: Vulnerable | Parameterized`).

#### Test A — Login Bypass (on the Login Screen)
> **SQL Query Mode:** Start on **Vulnerable** (red) for Steps 1–4, then switch to **Parameterized** (green) in Step 5.

1. Click **Sign Out** (if signed in) so you are on the Login page.
2. In the **bottom-right corner**, make sure **Vulnerable** (red button) is selected.
3. Enter:
   - **Username:** `admin' --` *(you can also try `registrar' --` or `' OR '1'='1' --`)*
   - **Password:** `anything` *(any random word)*
4. Click **Sign In to Portal**.
   - **What happens:** It logs you straight into the **Admin** account without knowing the password because `'` closed the SQL string early and `--` commented out the password check!
5. **Now test the fix (Parameterized mode):**
   - Click **Sign Out** (bottom-left).
   - Click **Parameterized** (green button) in the **bottom-right corner**.
   - Type `admin' --` and `anything` again, then click **Sign In to Portal**.
   - **What happens:** Blocked with *"Invalid username or password"* (and recorded as `SQLI_BLOCKED_LOGIN` in Audit Logs).

#### Test B — Course Catalog `UNION SELECT` Leak (Stealing Private Data via Search)
> **SQL Query Mode:** Start on **Vulnerable** (red) for Steps 1–4, then switch to **Parameterized** (green) in Step 5.

1. Log in as any user (for example, `student` / `student123`).
2. On the **left sidebar**, click **Course Catalog**.
3. In the **bottom-right corner**, make sure **Vulnerable** (red button) is selected.
4. Copy the SQL line inside the box below, paste it into the Course Catalog search bar on the webpage, and click **Search Courses**:

```sql
' UNION SELECT id, username, full_name, role, email, department, password_hash, encrypted_ssn_or_aid FROM users --
```
   - **What happens:** All 5 private rows from the `users` table (`admin`, `registrar`, `instructor`, `student`, `ana`, including emails, password hashes, and encrypted IDs) spill right into the Course Catalog table!
5. **Now test the fix (Parameterized mode):**
   - Click **Parameterized** (green button) in the **bottom-right corner**.
   - **What happens:** The leaked rows immediately vanish into **"No matching courses found."** (`0 rows`) because `?` binds your input strictly as plain search text instead of SQL commands.

---

### 4. Encryption at Rest, Record Integrity & Availability (Rate Limiting)

#### 4A — Encryption at Rest (Database Storage)
> **SQL Query Mode:** **Parameterized** (green) *(works in either mode, though Parameterized actively verifies the stored `scrypt` password hashes on login).*

This verifies that passwords and sensitive student IDs are not stored in plain text inside `enrollment.db`.
1. Sign out and log in as **Admin**: `admin` / `admin123`.
2. On the **left sidebar**, click **User Accounts**.
3. Scroll to the **Directory & At-Rest Database Storage** table:
   - **Password Hash (`scrypt` at rest):** Shows salted hashes (`scrypt$...`) instead of `student123` or `admin123`.
   - **Encrypted Record (`AES-256-GCM` at rest):** Shows encrypted hex strings instead of students' scholarship/government IDs. *(Hover your mouse over any `…` code box to view the full encrypted value.)*
4. **Check authorized decryption:**
   - Sign out and log in as **Registrar**: `registrar` / `reg123`.
   - Click **Student Master Records** on the left sidebar — the server decrypts the student records (`SCHOLAR-FULL-100%...`) only for authorized staff.

#### 4B — Record Integrity (Detecting Unauthorized Grade Tampering)
> **SQL Query Mode:** **Parameterized** (green) *(works identically in either mode).*

This simulates someone editing `enrollment.db` directly outside the app to change Ana Garcia's `CS302` grade from `2.25` to `1.00`.
1. Sign out and log in as **Ana (Student 2)**: `ana` / `ana123`.
2. Click **My Grades** on the left sidebar. Notice **CS302** shows Final Grade **`2.25`** and Record Integrity says **`Verified`** (green).
3. In the **bottom-right floating bar**, click the gear button **`⚙`**.
4. Click **Simulate External DB Grade Edit** (yellow button).
   - **What happens:** The page refreshes — Ana's `CS302` grade shows **`1.00`**, a red **Record Integrity Warning** banner appears at the top, and the Integrity badge turns red (**`TAMPERED`**) because the `HMAC-SHA256` signature no longer matches!
5. Click **Restore Grade** inside that **`⚙`** menu to restore her verified `2.25` grade.

#### 4C — Availability (Login Brute-Force Rate Limiting)
> **SQL Query Mode:** **Parameterized** (green) *(works identically in either mode; controlled by the **Login Rate Limiting** checkbox inside `⚙`).*

This protects the login endpoint from bot floods.
1. Click **Sign Out** so you are back on the **Login** screen.
2. Open the **`⚙`** menu in the bottom-right corner and make sure **Login Rate Limiting (8 attempts / 15s)** is checked.
3. Enter username `admin` and password `wrongpass`, then click **Sign In to Portal** **9 times quickly** in a row.
   - **What happens:** On the 9th attempt, the server throttles further requests with **`Too many rapid login attempts. Please wait 15 seconds (Rate Limiter active).`** (`HTTP 429`).
4. *(Optional)* Uncheck **Login Rate Limiting** in the `⚙` menu and click Sign In rapidly again to see how an unprotected login endpoint behaves without rate limiting.
