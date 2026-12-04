# Topic G: Designing Security Controls — PPT Slides & Complete Speaker Guide

This guide contains two parts:
1. **Part 1: Slide-by-Slide PPT Content & Speaker Script** — Strictly follows every bullet under **MUST COVER**, **REQUIRED DEMO**, and **ETHICS RULE** from your teacher's Topic G slide. You can copy each slide's bullets directly into PowerPoint / Canva (or open `slides.html` in your browser!).
2. **Part 2: Detailed Explanation for Every Live Demo Task** — Explains *what is happening behind the scenes*, *which lines in `server.js` make it work*, and *exact words you can say to your teacher* while testing each task in `README.md`.

---

# PART 1: PPT SLIDES (Strictly Following "MUST COVER" From Image 1)

---

## Slide 1 — Title Slide
**Slide Text:**
- **TOPIC G:** Designing Security Controls
- **System Case Study:** Greenfield University Online Enrollment System (Local Test Portal)
- **Ethics Rule:** *Demonstrate attacks only on your own local or test system (`127.0.0.1`). Never test on real school or public systems.*

**What to Say:**
> "Good day everyone. Our group is presenting **Topic G: Designing Security Controls**. Rather than just showing theory, we built a local dummy University Enrollment System backed by a real SQLite database (`127.0.0.1`) so we can safely test how security controls work — and what happens when they fail — following the strict ethics rule of never testing attacks on real school or public systems."

---

## Slide 2 — Security Goals: Confidentiality, Integrity, Availability (CIA Triad)
**Slide Bullets:**
- **Confidentiality** — Preventing unauthorized disclosure of sensitive data.
  - *In Enrollment System:* Students can view only their **own** grades and financial aid records; peers cannot see each other's records.
- **Integrity** — Preventing unauthorized creation, modification, or tampering of data.
  - *In Enrollment System:* Only Instructors can encode grades, and each grade record is sealed with an `HMAC-SHA256` checksum to detect database tampering.
- **Availability** — Ensuring authorized users have reliable, timely access to the system.
  - *In Enrollment System:* Login rate limiting (`HTTP 429`) prevents brute-force or bot floods from crashing the portal during enrollment week.

**What to Say:**
> "Every security control we design serves at least one of three core goals — the **CIA Triad**. First, **Confidentiality** keeps private data secret, such as preventing one student from viewing another student's grades or scholarship ID. Second, **Integrity** guarantees data is accurate and untampered — for example, making sure a grade of `2.25` cannot be secretly changed to `1.00`. Third, **Availability** ensures the enrollment portal stays online for real students during peak registration by blocking bot floods with rate limiting."

---

## Slide 3 — Authentication vs. Authorization
**Slide Bullets:**
- **Authentication (AuthN) — *"Who are you?"***
  - Verifies a user's identity using credentials (username + salted `scrypt` password hash, session token).
  - If Authentication fails → Server returns **`401 Unauthorized`** (user is unknown).
- **Authorization (AuthZ) — *"What can you do?"***
  - Happens **after** Authentication; checks whether the logged-in user has permission to access a specific route or action.
  - If Authorization fails → Server returns **`403 Forbidden`** (server knows *who* you are, but your role is not allowed).
- **Golden Design Rule:** Hiding a button on the webpage is **not** authorization — every backend API endpoint must verify permissions on the server.

**What to Say:**
> "People often confuse Authentication and Authorization, so here is the clearest distinction: **Authentication** asks *'Who are you?'* — proving your identity at login using your username and password. If that fails, you get a `401 Unauthorized`. **Authorization** happens *after* you log in and asks *'What are you allowed to do?'* Even if Juan is legitimately logged in as a Student, if he tries to open the Instructor grade-encoding URL, the backend blocks him with `403 Forbidden`."

---

## Slide 4 — Access Control Lists (ACLs) and User Roles (RBAC)
**Slide Bullets:**
- **Access Control List (ACL):**
  - Resource-centered: attaches a list of who can read/write directly onto an object or endpoint (e.g., `/api/grades` → `[Instructor: Write, Student: Deny]`).
  - Hard to manage individually when thousands of new students enroll every semester.
- **Role-Based Access Control (RBAC):**
  - Role-centered: permissions are grouped into job functions (**Student, Instructor, Registrar, Admin**), and users are assigned a role.
- **Core Design Principles:**
  - **Least Privilege:** Every role receives *only* the minimum permissions needed to do its job.
  - **Separation of Duties:** Critical workflows are split across roles — Students request enrollment, Registrars approve it, Instructors submit grades, and Admins manage accounts/logs.

**What to Say:**
> "How do we enforce Authorization? An **Access Control List (ACL)** lists permissions per resource, while **Role-Based Access Control (RBAC)** assigns permissions to job roles like Student, Instructor, Registrar, and Admin. RBAC scales cleanly for universities and lets us enforce two vital principles: **Least Privilege** — giving each role only what it needs — and **Separation of Duties**, where no single person controls the whole academic record alone."

---

## Slide 5 — REQUIRED DEMO 1: Enrollment System Role & Permission Matrix
**Slide Table:**

| Permission / Module | Protected Endpoint | Student | Instructor | Registrar | Admin |
| :--- | :--- | :---: | :---: | :---: | :---: |
| View Course Catalog | `GET /api/courses` | ✅ | ✅ | ✅ | ✅ |
| Enroll / Drop Own Subjects | `POST /api/enrollments` | ✅ | ❌ | ❌ | ❌ |
| View Own Grades | `GET /api/my-grades` | ✅ | ❌ | ❌ | ❌ |
| View Class Roster | `GET /api/roster` | ❌ | ✅ | ✅ | ❌ |
| Submit / Encode Grades | `POST /api/grades` | ❌ | ✅ | ❌ | ❌ |
| Approve / Reject Enrollment | `POST /api/registrar/enrollments` | ❌ | ❌ | ✅ | ❌ |
| View Master Student Records | `GET /api/registrar/records` | ❌ | ❌ | ✅ | ❌ |
| Manage Users & Role Matrix | `GET/POST /api/admin/users` | ❌ | ❌ | ❌ | ✅ |
| View Security Audit Logs | `GET /api/admin/audit-logs` | ❌ | ❌ | ❌ | ✅ |

**What to Say:**
> "Here is the **Role and Permission Matrix** we designed and implemented in SQLite for our Enrollment System. Notice Separation of Duties in action: even the **Admin** cannot encode grades or approve student enrollments — Admin manages accounts, permissions, and security logs, while **Instructors** encode grades and **Registrars** approve enrollments."

---

## Slide 6 — Encryption: Data at Rest vs. Data in Transit
**Slide Bullets:**
- **Encryption for Data at Rest (Stored on Disk / Database):**
  - Protects database files (`enrollment.db`) and backups if storage is stolen or leaked via SQL injection.
  - **Passwords:** One-way salted hashing (`scrypt`) — never stored or decrypted back into plaintext.
  - **Sensitive Records (Gov IDs / Financial Aid):** Two-way authenticated encryption (`AES-256-GCM`) so authorized Registrars can decrypt when needed, while attackers only see ciphertext.
- **Encryption for Data in Transit (Moving Across Networks):**
  - Protects login passwords, session tokens, and grades traveling across campus Wi-Fi or the internet.
  - **Plain HTTP:** Sends credentials in readable plaintext (vulnerable to packet sniffing / Man-in-the-Middle).
  - **HTTPS (TLS 1.3):** Encrypts the entire communication channel between browser and server.

**What to Say:**
> "Data needs protection in two places: **at rest** and **in transit**. **Data at rest** means data sitting inside our SQLite database on disk — we hash passwords one-way using salted `scrypt`, and we encrypt sensitive student scholarship/ID numbers using `AES-256-GCM`. **Data in transit** means data moving across Wi-Fi or the internet — where **HTTPS / TLS** encrypts network packets so someone sniffing campus Wi-Fi cannot read passwords or session tokens."

---

## Slide 7 — Audit Trails and Logging
**Slide Bullets:**
- **Purpose of Audit Trails:**
  - Provides **accountability, non-repudiation, intrusion detection, and forensic reconstruction** after an incident.
- **What Every Audit Log Entry Must Record:**
  - **When:** Exact UTC timestamp
  - **Who:** Username, Role, and IP address
  - **What & Where:** Action attempted and target endpoint/resource
  - **Outcome:** `200_OK`, `401_FAIL`, `403_FORBIDDEN`, `429_BLOCKED`, or `ALERT_SQLI`
- **What NEVER to Log:**
  - Never log plaintext passwords, session tokens, or encryption keys (otherwise the log file itself becomes a security leak!).

**What to Say:**
> "Preventive controls aren't enough — we also need detective controls through **Audit Trails and Logging**. Every sensitive action in our enrollment system writes a permanent record in `audit_logs`: *who* did *what*, *when*, *where*, and whether it succeeded or failed — such as `403_FORBIDDEN` attempts or `ALERT_SQLI` attacks — while strictly avoiding logging sensitive secrets like passwords or tokens."

---

## Slide 8 — Security Issues in Design vs. in Operation
**Slide Bullets:**
- **Security Issues in Design (Built-in architectural/code flaws *before* deployment):**
  - Concatenating user input directly into SQL strings (causes SQL Injection).
  - Checking roles only on the frontend UI instead of backend API middleware.
  - Storing plaintext passwords or giving one role unchecked privileges.
- **Security Issues in Operation (Human, config, or runtime mistakes *during* live use):**
  - Admin accidentally assigning a Student helper to the `Admin` role.
  - Staff using weak/shared passwords (`admin123`) or writing passwords on sticky notes.
  - Letting HTTPS/TLS certificates expire, disabling rate limits, or never reviewing audit logs.

**What to Say:**
> "Finally, security failures happen at two different stages: **in Design** versus **in Operation**. A **design flaw** is baked into the code or architecture — like concatenating SQL queries or forgetting server-side authorization checks. An **operational issue** happens when a well-designed system is mismanaged in real life — like an admin accidentally giving a student assistant Admin privileges, sharing passwords, or ignoring security alerts in the audit log."

---

## Slide 9 — REQUIRED DEMO 2: SQL Injection & Parameterized Queries
**Slide Bullets:**
- **What is SQL Injection (SQLi)?**
  - A **design flaw** where untrusted user input is concatenated directly into a SQL query string, allowing characters like `'` and `--` to alter SQL logic.
  - *Impact:* Authentication bypass (`admin' --`) or confidential data theft (`UNION SELECT ... FROM users`).
- **Vulnerable Code (String Concatenation):**
  ```js
  const sql = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
  ```
- **Secure Fix — Parameterized Queries (Prepared Statements):**
  ```js
  const stmt = db.prepare('SELECT * FROM users WHERE username = ?');
  const user = stmt.get(username);
  ```
- **Why Parameterized Queries Stop SQLi:**
  - The database compiles and locks the SQL command structure (`?`) **first**, then inserts user input strictly into a non-executable **data slot**.

**What to Say:**
> "Before we jump into our live system demo, here is the core mechanism behind SQL Injection and its fix. In vulnerable code, user input is pasted straight into the SQL string, mixing *data* with *code*. When a user enters `admin' --`, the single quote closes the string early and `--` comments out the password check! Parameterized queries fix this permanently by compiling the SQL query with a `?` placeholder **first**. When `admin' --` is passed into `.get(username)`, SQLite treats the entire input purely as literal text — searching for a user literally named `admin' --` — so it can never execute as SQL commands."

---
---

# PART 2: DETAILED TASK-BY-TASK DEMO & EXPLANATION GUIDE

Use this section while demonstrating your live dummy system (`http://127.0.0.1:3000`). Each task tells you **what to click**, **what happens in the code/database**, and **exact words to explain it accurately**.

---

## TASK 1: Real Enrollment Workflow Across Roles
- **Mode:** Set bottom-right toggle to **Parameterized** (green).
- **Topics Covered:** *RBAC User Roles, Separation of Duties, Integrity (`HMAC-SHA256`).*
- **Code Reference:** `server.js` lines `206–217` (Role Matrix), `647–673` (Student Enroll), `795–820` (Registrar Approve), `740–776` (Instructor Grade Submit).

### Step-by-Step & What to Explain:
1. **Log in as Student (`student` / `student123`)** → Go to **My Enrollment** → Enroll in `IT204`.
   - **Explain:** *"Juan is authenticated as a **Student**. Under Least Privilege, he can submit an enrollment request for himself (`enrollment:self`), which saves to SQLite with status `Pending`. Notice he has no menu or permission to approve his own enrollment or edit grades."*
2. **Sign out → Log in as Registrar (`registrar` / `reg123`)** → Go to **Enrollment Approvals** → Click **Approve** on Juan's `IT204`.
   - **Explain:** *"Because of **Separation of Duties**, a separate role — the **Registrar** — reviews and approves pending registrations (`enrollment:approve`). Notice the Registrar can approve enrollments, but cannot encode course grades."*
3. **Sign out → Log in as Instructor (`instructor` / `inst123`)** → Go to **Submit Grades** → Enter Midterm `1.50` and Final `1.25` for Juan's `IT204` → Click **Save Grade**.
   - **Explain:** *"Now the **Instructor** (`grades:submit`) encodes the official grade. Behind the scenes (`server.js` line 767), the server also computes an `HMAC-SHA256` cryptographic signature over the student ID, course ID, and grade to protect **Data Integrity**."*
4. **Sign out → Log in as Student (`student` / `student123`)** → Go to **My Grades**.
   - **Explain:** *"Juan now sees his `1.25` grade with a green `Verified` integrity badge — and because of **Confidentiality**, the query (`WHERE e.student_id = ?`) scopes results strictly to Juan's own user ID so he can never view Ana's grades."*

---

## TASK 2: Authentication (`401`) vs. Role Authorization (`403`) & Role Matrix
- **Mode:** **Parameterized** (green).
- **Topics Covered:** *Authentication vs. Authorization, ACLs & User Roles, Required Demo (Role & Permission Matrix), Audit Trails, Design vs. Operation.*
- **Code Reference:** `server.js` lines `344–374` (`requirePermission` middleware).

### Step-by-Step & What to Explain:
1. **Stay logged in as `student` (`Juan Dela Cruz`)**. Notice the left sidebar only shows Student links.
2. Click the browser address bar and change `#/my-grades` to:
   - `http://127.0.0.1:3000/#/grades` *(Instructor page)* → Shows **`403 Forbidden — Access Denied`**
   - `http://127.0.0.1:3000/#/approvals` *(Registrar page)* → Shows **`403 Forbidden — Access Denied`**
   - `http://127.0.0.1:3000/#/admin/users` *(Admin page)* → Shows **`403 Forbidden — Access Denied`**
   - **Explain:** *"Why did we test typing the URL directly? Because hiding links on the sidebar is only UI convenience, NOT security! A **design flaw** happens if a developer hides buttons on the frontend without checking permissions on the backend. Here, our server middleware (`requirePermission` in `server.js` line 344) checks two things on every API call: first **Authentication** (if you aren't logged in at all, you get `401 Unauthorized`), and second **Authorization** against the `role_permissions` SQLite table. Since Juan is logged in as `Student`, Authentication passed, so the server knows WHO he is — but Authorization failed with **`403 Forbidden`** because `Student` does not have `grades:submit` or `users:manage`."*
3. **Sign out → Log in as Admin (`admin` / `admin123`)**:
   - Click **Role & Permission Matrix** (`#/admin/permissions`):
     - **Explain:** *"This is our live **Role and Permission Matrix** stored in SQLite for **Student, Instructor, Registrar, and Admin**. Here we can also demonstrate an **Operational Security Issue**: even if the software is well-designed, if an Admin misconfigures this matrix in operation — for example, clicking `Allowed` for `Student` on `Submit Grades` — students would gain unauthorized privileges immediately."*
   - Click **Audit Logs** (`#/admin/audit-logs`):
     - **Explain:** *"Every single `403_FORBIDDEN` attempt Juan just made is permanently recorded here in `audit_logs` with timestamp, username, role, target endpoint, and status — giving the security team full **accountability and intrusion visibility**."*

---

## TASK 3 — Test A: SQL Injection Login Bypass vs. Parameterized Fix
- **Mode:** Start on **Vulnerable** (red), then switch to **Parameterized** (green).
- **Topics Covered:** *Required Demo (SQL Injection & Parameterized Queries), Authentication Bypass, Security Flaw in Design.*
- **Code Reference:** `server.js` lines `440–444` (Vulnerable) vs. lines `502–505` (Parameterized).

### Step-by-Step & What to Explain:
1. Sign out to the **Login** screen. Click **Vulnerable** (red) at the bottom-right.
2. Type Username: `admin' --` and Password: `anything` → Click **Sign In to Portal**.
   - **Explain what happened:**
     *"We just logged into the **Admin** account without knowing the Admin's password! Look at `server.js` line 441 to see why:*
     ```sql
     SELECT ... FROM users WHERE username = 'admin' --' AND legacy_plain_password = 'anything' AND is_active = 1
     ```
     *Because the vulnerable code concatenated `${username}` directly into the SQL string, the single quote `'` after `admin` closed the username string early. Then `--` is the SQL comment symbol — it told SQLite to completely ignore the rest of the query (`AND password = ...`)! So the query became simply `WHERE username = 'admin'`, logging us straight in as Admin."*
3. **Now demonstrate the Parameterized Query fix:**
   - Sign out → Switch the bottom-right button to **Parameterized** (green).
   - Type `admin' --` and `anything` again → Click **Sign In to Portal** → Rejected with *"Invalid username or password"*.
   - **Explain why Parameterized Queries prevented it (`server.js` lines 503–504):**
     *"Look at lines 503–504 in `server.js`:*
     ```js
     const paramSql = 'SELECT ... FROM users WHERE username = ? AND is_active = 1';
     const user = db.prepare(paramSql).get(String(username));
     ```
     *Instead of pasting `${username}` into the SQL string, we put a `?` parameter placeholder. `db.prepare()` compiles and locks the SQL query structure **before** reading the user's input. When `admin' --` is passed into `.get()`, SQLite puts that entire string inside a literal data slot — searching for a user whose actual username is the 9 characters `admin' --`. Since no such user exists, it returns `0` rows, blocks the attack, and logs `SQLI_BLOCKED_LOGIN` in the Audit Trail."*

---

## TASK 3 — Test B: Course Catalog `UNION SELECT` Data Breach vs. Parameterized Fix
- **Mode:** Start on **Vulnerable** (red), then switch to **Parameterized** (green).
- **Topics Covered:** *Required Demo (SQL Injection & Parameterized Queries), Confidentiality Breach.*
- **Code Reference:** `server.js` lines `591–595` (Vulnerable) vs. lines `612–621` (Parameterized).

### Step-by-Step & What to Explain:
1. Log in as `student` / `student123` → Click **Course Catalog**. Make sure **Vulnerable** (red) is selected.
2. Paste into the search bar and click **Search Courses**:
   ```sql
   ' UNION SELECT id, username, full_name, role, email, department, password_hash, encrypted_ssn_or_aid FROM users --
   ```
   - **Explain what happened:**
     *"Even though Juan is only a Student searching for courses, the vulnerable `LIKE '%${search}%'` query (`server.js` line 592) allowed our single quote `'` to break out of the `LIKE` string and execute a **`UNION SELECT`** command! In SQL, `UNION` combines results from a second query onto the first query. So we forced SQLite to attach all 5 private rows from the `users` table right onto the Course Catalog table — violating **Confidentiality** by leaking usernames, emails, password hashes, and encrypted IDs onto a public page!"*
3. Click **Parameterized** (green) at the bottom-right.
   - **Explain why it vanished into `"No matching courses found."` (`server.js` lines 613–621):**
     *"The moment we switch to **Parameterized** mode (`WHERE c.code LIKE ?`), SQLite treats that giant `' UNION SELECT ...` string as plain search text — literally asking: 'Is there a course whose title contains the phrase UNION SELECT?' There isn't, so it safely returns `0` courses and leaks zero user data."*

---

## TASK 4A: Encryption at Rest (`scrypt` + `AES-256-GCM`)
- **Mode:** **Parameterized** (green).
- **Topics Covered:** *Encryption (Data at Rest vs. Data in Transit), Confidentiality, Defense in Depth.*
- **Code Reference:** `server.js` lines `52–83` (`hashPassword`, `encryptField`, `decryptField`).

### Step-by-Step & What to Explain:
1. Log in as **Admin** (`admin` / `admin123`) → Click **User Accounts** (`#/admin/users`).
   - **Explain:** *"Remember in Test 3B when the SQL injection leaked the `users` table? Even when the attacker stole the `users` table, they STILL did not get plain-text passwords or plain-text student financial IDs! That is **Encryption at Rest** (Defense in Depth):*
     1. *Passwords are hashed one-way with a random 16-byte salt using **`scrypt`** (`server.js` line 52) — nobody, not even the Admin, can reverse a hash back into `student123`.*
     2. *Sensitive student IDs and scholarship records are encrypted on disk using **`AES-256-GCM`** (`server.js` line 65), stored as `IV : AuthTag : Ciphertext`."*
2. Sign out → Log in as **Registrar** (`registrar` / `reg123`) → Click **Student Master Records** (`#/records`).
   - **Explain:** *"Because the Registrar has the `records:view_all` permission, the server uses its KMS secret key in memory to decrypt the `AES-256-GCM` field on the fly (`SCHOLAR-FULL-100%...`) and logs `RECORDS_VIEW` to the Audit Trail. Meanwhile, in production deployment, **Encryption in Transit (HTTPS / TLS 1.3)** wraps the network connection between the browser and server so nobody on campus Wi-Fi can sniff passwords or decrypted records."*

---

## TASK 4B: Record Integrity (Detecting Direct Database Tampering)
- **Mode:** **Parameterized** (green).
- **Topics Covered:** *Integrity (CIA Triad).*
- **Code Reference:** `server.js` lines `85–91` (`signGradeIntegrity`) & lines `706–711` (Verification).

### Step-by-Step & What to Explain:
1. Log in as **Ana** (`ana` / `ana123`) → Click **My Grades** (`CS302` is `2.25`, `Verified`).
2. Click **`⚙`** at the bottom-right → Click **Simulate External DB Grade Edit**.
   - **Explain:** *"What if an attacker or rogue insider opens the `enrollment.db` file directly on the server and edits Ana's `CS302` grade from `2.25` to `1.00`, bypassing the web app? Because they don't possess the application's secret `HMAC-SHA256` signing key, the stored `integrity_hash` no longer matches `HMAC(enrollmentId | studentId | courseId | grade)`! The portal immediately flags **`TAMPERED`** in red and displays a Record Integrity Warning — proving **Integrity** detection."*
3. Click **Restore Grade** inside **`⚙`** to restore `2.25`.

---

## TASK 4C: Availability (Login Brute-Force Rate Limiting)
- **Mode:** **Parameterized** (green), with **Login Rate Limiting** checked inside `⚙`.
- **Topics Covered:** *Availability (CIA Triad), Operational Controls.*
- **Code Reference:** `server.js` lines `380–390` (`checkRateLimit`) & lines `428–434` (`429 Too Many Requests`).

### Step-by-Step & What to Explain:
1. Sign out to the **Login** screen → Type `admin` / `wrongpass` and click **Sign In** **9 times rapidly**.
   - **Explain:** *"On the 9th rapid request within 15 seconds, the server responds with **`429 Too Many Requests`** and logs `RATE_LIMITED` in the Audit Log. Without rate limiting, an attacker running a password-guessing script could send thousands of expensive `scrypt` login checks per second, exhausting CPU and locking legitimate students out during enrollment week — a classic **Availability** failure. If an admin unchecks Rate Limiting in live production and forgets to turn it back on, that's another example of a **Security Issue in Operation**."*

---

## Quick Teacher Q&A Cheat Sheet (Likely Questions!)

1. **Q: *"If you already use RBAC permissions, why did the Student still steal user accounts in Test 3B?"***
   - **A:** Because `courses:view` legitimately allows a Student to call `GET /api/courses`, and the SQL injection flaw inside that allowed endpoint bypassed table boundaries inside the database! That proves why **RBAC alone cannot save vulnerable SQL code** — you need both Authorization *and* Parameterized Queries.
2. **Q: *"Why didn't you encrypt passwords with AES-256 like the Student IDs instead of hashing them with `scrypt`?"***
   - **A:** Because the server never needs to read your original password back — it only needs to verify if what you typed hashes to the same value! One-way salted hashing (`scrypt`) is safer than reversible encryption for passwords because even if the server's encryption key leaks, one-way hashes still cannot be decrypted.
3. **Q: *"Can input validation (like blocking the word `SELECT` or `'`) replace parameterized queries?"***
   - **A:** No! Blocklists break legitimate names like `O'Connor` (`'`) or courses like `"SELECT Topics in Computing"`, and attackers often bypass filters with encodings. **Parameterized queries (`?`)** solve the root cause structurally at the database driver level.
