/**
 * GREENFIELD UNIVERSITY — DUMMY ENROLLMENT SYSTEM (LOCAL TEST SERVER)
 * ===================================================================
 * A realistic, functional dummy University Enrollment Portal for local
 * security testing (Authentication, RBAC Authorization, Role & Permission
 * Matrix, AES-256-GCM encryption at rest, scrypt password hashing,
 * HMAC grade integrity, rate limiting, audit trails, and a switchable
 * Vulnerable vs. Parameterized SQL engine for login & course search).
 *
 * Bound strictly to 127.0.0.1 (localhost) for safe local testing.
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const HOST = '127.0.0.1';
const PORT = process.env.PORT ? Number(process.env.PORT) : 3000;
const DB_PATH = path.join(__dirname, 'enrollment.db');
const PUBLIC_DIR = path.join(__dirname, 'public');

// Remove older simulation DB file if left over from previous version
const OLD_DB_PATH = path.join(__dirname, 'enrollment_sim.db');
if (fs.existsSync(OLD_DB_PATH)) {
  try { fs.unlinkSync(OLD_DB_PATH); } catch {}
}

// Cryptographic keys for local system
const AT_REST_KEY = crypto.scryptSync('greenfield-univ-kms-key-2026', 'enrollment-storage-salt', 32);
const HMAC_SECRET = 'greenfield-univ-record-integrity-secret-2026';

// Runtime security configuration (toggleable via subtle dev bar for testing)
const securityConfig = {
  sqlMode: 'vulnerable', // 'vulnerable' | 'parameterized'
  rateLimitEnabled: true
};

// Session store: token -> { userId, username, fullName, role, department, studentNo, loginTime }
const sessions = new Map();

// Login rate limiter tracker: ip -> { count, windowStart }
const loginAttempts = new Map();
const MAX_LOGIN_ATTEMPTS_PER_WINDOW = 8;
const RATE_WINDOW_MS = 15000;

// ============================================================================
// CRYPTOGRAPHY (Password Hashing, AES-256-GCM At-Rest, Grade Integrity)
// ============================================================================

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 32).toString('hex');
  return `scrypt$${salt}$${hash}`;
}

function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  const actualHex = crypto.scryptSync(password, salt, 32).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(expectedHex, 'hex'), Buffer.from(actualHex, 'hex'));
}

function encryptField(plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', AT_REST_KEY, iv);
  const enc = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${enc.toString('hex')}`;
}

function decryptField(ciphertext) {
  try {
    const [ivHex, tagHex, encHex] = String(ciphertext).split(':');
    const decipher = crypto.createDecipheriv('aes-256-gcm', AT_REST_KEY, Buffer.from(ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
    const dec = Buffer.concat([decipher.update(Buffer.from(encHex, 'hex')), decipher.final()]);
    return dec.toString('utf8');
  } catch {
    return '[CORRUPTED CIPHERTEXT]';
  }
}

function signGradeIntegrity(enrollmentId, studentId, courseId, midterm, finalGrade) {
  return crypto
    .createHmac('sha256', HMAC_SECRET)
    .update(`${enrollmentId}|${studentId}|${courseId}|${midterm ?? ''}|${finalGrade ?? ''}`)
    .digest('hex')
    .slice(0, 24);
}

// ============================================================================
// DATABASE INITIALIZATION & SEEDING
// ============================================================================

const db = new DatabaseSync(DB_PATH);

function seedDatabase() {
  db.exec(`
    DROP TABLE IF EXISTS audit_logs;
    DROP TABLE IF EXISTS enrollments;
    DROP TABLE IF EXISTS courses;
    DROP TABLE IF EXISTS role_permissions;
    DROP TABLE IF EXISTS users;

    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('Student', 'Instructor', 'Registrar', 'Admin')),
      department TEXT NOT NULL,
      id_number TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      legacy_plain_password TEXT NOT NULL, -- Used ONLY when sqlMode = 'vulnerable' to allow SQLi login testing
      encrypted_ssn_or_aid TEXT NOT NULL,  -- Encrypted at rest (AES-256-GCM)
      is_active INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE role_permissions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      permission_key TEXT UNIQUE NOT NULL,
      module_name TEXT NOT NULL,
      action_label TEXT NOT NULL,
      endpoint_pattern TEXT NOT NULL,
      Student INTEGER NOT NULL DEFAULT 0,
      Instructor INTEGER NOT NULL DEFAULT 0,
      Registrar INTEGER NOT NULL DEFAULT 0,
      Admin INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE courses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      code TEXT UNIQUE NOT NULL,
      title TEXT NOT NULL,
      units INTEGER NOT NULL,
      instructor_id INTEGER NOT NULL,
      instructor_name TEXT NOT NULL,
      schedule TEXT NOT NULL,
      room TEXT NOT NULL,
      capacity INTEGER NOT NULL
    );

    CREATE TABLE enrollments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      student_id INTEGER NOT NULL,
      course_id INTEGER NOT NULL,
      term TEXT NOT NULL DEFAULT '1st Sem AY 2026-2027',
      status TEXT NOT NULL CHECK (status IN ('Pending', 'Approved', 'Rejected')),
      midterm_grade TEXT,
      final_grade TEXT,
      remarks TEXT,
      integrity_hash TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE(student_id, course_id)
    );

    CREATE TABLE audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp TEXT NOT NULL,
      username TEXT NOT NULL,
      role TEXT NOT NULL,
      action TEXT NOT NULL,
      resource TEXT NOT NULL,
      status TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      details TEXT NOT NULL
    );
  `);

  // 1. Seed Users (Student, Instructor, Registrar, Admin)
  const insertUser = db.prepare(`
    INSERT INTO users (username, full_name, email, role, department, id_number, password_hash, legacy_plain_password, encrypted_ssn_or_aid)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const users = [
    ['admin', 'Maria Clara Cruz', 'm.cruz@greenfield.edu.local', 'Admin', 'IT Security Office', 'ADM-2020-001', 'admin123', 'GOV-ID-9910-4412 | Clearance: L4'],
    ['registrar', 'Roberto Reyes', 'r.reyes@greenfield.edu.local', 'Registrar', 'Office of the Registrar', 'REG-2019-014', 'reg123', 'GOV-ID-4421-8830 | Master Custodian'],
    ['instructor', 'Prof. Elena Santos', 'e.santos@greenfield.edu.local', 'Instructor', 'College of Computer Studies', 'FAC-2021-108', 'inst123', 'TIN-310-994-112 | Faculty Rank: Assoc Prof'],
    ['student', 'Juan Dela Cruz', 'j.delacruz@greenfield.edu.local', 'Student', 'BS Computer Science (3rd Yr)', '2024-10492', 'student123', 'SCHOLAR-FULL-100% | Stipend Acct: ****4821'],
    ['ana', 'Ana Marie Garcia', 'a.garcia@greenfield.edu.local', 'Student', 'BS Information Tech (2nd Yr)', '2025-20815', 'ana123', 'FIN-AID-50% | Guardian: L. Garcia (0917-555-0192)']
  ];

  for (const [uname, fullName, email, role, dept, idNum, plainPw, secretAid] of users) {
    insertUser.run(
      uname,
      fullName,
      email,
      role,
      dept,
      idNum,
      hashPassword(plainPw),
      plainPw,
      encryptField(secretAid)
    );
  }

  // 2. Seed Role & Permission Matrix
  const insertPerm = db.prepare(`
    INSERT INTO role_permissions (permission_key, module_name, action_label, endpoint_pattern, Student, Instructor, Registrar, Admin)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const perms = [
    ['courses:view', 'Course Catalog', 'View & search offered courses', 'GET /api/courses', 1, 1, 1, 1],
    ['enrollment:self', 'Student Enrollment', 'Enroll in or drop own pending subjects', 'POST /api/enrollments', 1, 0, 0, 0],
    ['grades:view_own', 'Student Grades', 'View own grades & academic standing', 'GET /api/my-grades', 1, 0, 0, 0],
    ['roster:view', 'Class Roster', 'View enrolled student lists per course', 'GET /api/roster', 0, 1, 1, 0],
    ['grades:submit', 'Grade Encoding', 'Encode & update student midterm/final grades', 'POST /api/grades', 0, 1, 0, 0],
    ['enrollment:approve', 'Enrollment Approval', 'Approve or reject student course registrations', 'POST /api/registrar/enrollments', 0, 0, 1, 0],
    ['records:view_all', 'Master Student Records', 'View all transcripts & decrypted student records', 'GET /api/registrar/records', 0, 0, 1, 0],
    ['users:manage', 'User Management', 'Create accounts, toggle active status & roles', 'GET/POST /api/admin/users', 0, 0, 0, 1],
    ['permissions:manage', 'Role & Permission Matrix', 'View & configure RBAC permission matrix', 'GET/POST /api/admin/permissions', 0, 0, 0, 1],
    ['audit:view', 'Security Audit Logs', 'Inspect system audit trails & security events', 'GET /api/admin/audit-logs', 0, 0, 0, 1]
  ];

  for (const p of perms) insertPerm.run(...p);

  // 3. Seed Courses (instructor has id = 3)
  const insertCourse = db.prepare(`
    INSERT INTO courses (code, title, units, instructor_id, instructor_name, schedule, room, capacity)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  insertCourse.run('CS302', 'Information Assurance and Security 1', 3, 3, 'Prof. Elena Santos', 'MWF 10:00-11:00 AM', 'CCS Lab 2', 35);
  insertCourse.run('CS305', 'Database Management Systems', 3, 3, 'Prof. Elena Santos', 'TTh 1:00-2:30 PM', 'CCS Rm 304', 40);
  insertCourse.run('IT204', 'Computer Networking 2', 3, 3, 'Prof. Elena Santos', 'MWF 2:00-3:00 PM', 'NetLab 1', 30);
  insertCourse.run('CS401', 'Software Engineering 1', 3, 3, 'Prof. Elena Santos', 'TTh 9:00-10:30 AM', 'CCS Rm 201', 35);
  insertCourse.run('GE108', 'Ethics in Information Technology', 3, 3, 'Prof. Elena Santos', 'Fri 1:00-4:00 PM', 'AVR B', 45);

  // 4. Seed Enrollments (Juan = user 4, Ana = user 5)
  const now = new Date().toISOString();
  const insertEnr = db.prepare(`
    INSERT INTO enrollments (id, student_id, course_id, status, midterm_grade, final_grade, remarks, integrity_hash, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const seedEnr = [
    [1, 4, 1, 'Approved', '1.50', '1.25', 'Passed', now],
    [2, 4, 2, 'Pending', null, null, 'Awaiting Registrar', now],
    [3, 5, 1, 'Approved', '2.00', '2.25', 'Passed', now],
    [4, 5, 3, 'Approved', '1.75', null, 'In Progress', now],
    [5, 5, 4, 'Pending', null, null, 'Awaiting Registrar', now]
  ];
  for (const [id, sid, cid, status, mid, fin, rem, ts] of seedEnr) {
    const hash = signGradeIntegrity(id, sid, cid, mid, fin);
    insertEnr.run(id, sid, cid, status, mid, fin, rem, hash, ts);
  }

  logAudit('SYSTEM', 'System', 'DB_SEED', 'enrollment.db', 'OK', '127.0.0.1', 'Enrollment portal initialized with default accounts, courses, and RBAC matrix.');
}

function logAudit(username, role, action, resource, status, ip, details) {
  db.prepare(`
    INSERT INTO audit_logs (timestamp, username, role, action, resource, status, ip_address, details)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    new Date().toISOString(),
    username || 'anonymous',
    role || 'Unauthenticated',
    action,
    resource,
    status,
    ip || '127.0.0.1',
    details
  );
}

seedDatabase();

// ============================================================================
// HTTP & ACCESS CONTROL HELPERS
// ============================================================================

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (c) => {
      raw += c;
      if (raw.length > 1e6) {
        reject(new Error('Request body too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Malformed JSON'));
      }
    });
    req.on('error', reject);
  });
}

function json(res, status, payload) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store'
  });
  res.end(JSON.stringify(payload));
}

function getClientIp(req) {
  return req.socket?.remoteAddress || '127.0.0.1';
}

function getSession(req) {
  const header = req.headers['authorization'] || '';
  if (!header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  const sess = sessions.get(token);
  if (!sess) return null;
  // Re-verify user still active in DB
  const dbUser = db.prepare('SELECT id, username, full_name, email, role, department, id_number, is_active FROM users WHERE id = ?').get(sess.userId);
  if (!dbUser || !dbUser.is_active) {
    sessions.delete(token);
    return null;
  }
  return {
    token,
    userId: dbUser.id,
    username: dbUser.username,
    fullName: dbUser.full_name,
    email: dbUser.email,
    role: dbUser.role,
    department: dbUser.department,
    idNumber: dbUser.id_number
  };
}

function getPermissionsForRole(role) {
  const validRoles = ['Student', 'Instructor', 'Registrar', 'Admin'];
  if (!validRoles.includes(role)) return [];
  const rows = db.prepare('SELECT permission_key, Student, Instructor, Registrar, Admin FROM role_permissions').all();
  return rows.filter((r) => r[role] === 1).map((r) => r.permission_key);
}

/**
 * Enforces both Authentication (401) and Role-Based Authorization (403)
 */
function requirePermission(req, res, permissionKey, resourcePath) {
  const ip = getClientIp(req);
  const sess = getSession(req);

  if (!sess) {
    logAudit('anonymous', 'Unauthenticated', 'ACCESS_DENIED_401', resourcePath, '401_UNAUTH', ip, `Unauthenticated request blocked; required permission "${permissionKey}".`);
    json(res, 401, {
      error: 'Authentication Required (401)',
      message: 'You must be signed in to access this resource.',
      requiredPermission: permissionKey
    });
    return null;
  }

  const permRow = db.prepare('SELECT * FROM role_permissions WHERE permission_key = ?').get(permissionKey);
  const allowed = permRow && permRow[sess.role] === 1;

  if (!allowed) {
    logAudit(sess.username, sess.role, 'ACCESS_DENIED_403', resourcePath, '403_FORBIDDEN', ip, `Authorization failed: role "${sess.role}" does not hold permission "${permissionKey}".`);
    json(res, 403, {
      error: 'Access Denied — 403 Forbidden',
      message: `Your account (${sess.username} — Role: ${sess.role}) is authenticated, but not authorized for "${permRow ? permRow.action_label : permissionKey}" [${permissionKey}].`,
      actor: sess.username,
      role: sess.role,
      requiredPermission: permissionKey
    });
    return null;
  }

  return sess;
}

function hasSqlMetaChars(str) {
  return /('|--|;|\bUNION\b|\bSELECT\b|\bOR\b\s+['"]?\w+['"]?\s*=\s*['"]?\w+)/i.test(String(str || ''));
}

function checkRateLimit(ip) {
  if (!securityConfig.rateLimitEnabled) return true;
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now - entry.windowStart > RATE_WINDOW_MS) {
    loginAttempts.set(ip, { count: 1, windowStart: now });
    return true;
  }
  entry.count += 1;
  return entry.count <= MAX_LOGIN_ATTEMPTS_PER_WINDOW;
}

// ============================================================================
// API ROUTES FOR THE ENROLLMENT PORTAL
// ============================================================================

async function handleApi(req, res, urlObj) {
  const pathname = urlObj.pathname;
  const ip = getClientIp(req);

  // --- SUBTLE TEST CONFIG ENDPOINTS (SQL Mode & Reset) ---
  if (req.method === 'GET' && pathname === '/api/test-config') {
    return json(res, 200, { ...securityConfig });
  }

  if (req.method === 'POST' && pathname === '/api/test-config') {
    const body = await parseBody(req);
    if (body.sqlMode === 'vulnerable' || body.sqlMode === 'parameterized') {
      securityConfig.sqlMode = body.sqlMode;
      logAudit('TEST_HARNESS', 'Config', 'SQL_ENGINE_MODE', 'server.sqlMode', 'CHANGED', ip, `Switched SQL query mode to "${securityConfig.sqlMode}".`);
    }
    if (typeof body.rateLimitEnabled === 'boolean') {
      securityConfig.rateLimitEnabled = body.rateLimitEnabled;
      loginAttempts.clear();
      logAudit('TEST_HARNESS', 'Config', 'RATE_LIMIT_MODE', 'server.rateLimit', 'CHANGED', ip, `Set login rate limiting to ${securityConfig.rateLimitEnabled ? 'ENABLED' : 'DISABLED'}.`);
    }
    return json(res, 200, { ok: true, ...securityConfig });
  }

  if (req.method === 'POST' && pathname === '/api/test-reset') {
    sessions.clear();
    loginAttempts.clear();
    seedDatabase();
    return json(res, 200, { ok: true, message: 'Enrollment database and sessions reset to initial seed data.', ...securityConfig });
  }

  // --- AUTHENTICATION: LOGIN / LOGOUT / SESSION ---
  if (req.method === 'POST' && pathname === '/api/auth/login') {
    if (!checkRateLimit(ip)) {
      logAudit('anonymous', 'Unauthenticated', 'RATE_LIMITED', '/api/auth/login', '429_BLOCKED', ip, 'Too many rapid login attempts; throttled to preserve system availability.');
      return json(res, 429, {
        error: '429 Too Many Requests',
        message: 'Too many rapid login attempts. Please wait 15 seconds (Rate Limiter active).'
      });
    }

    const { username = '', password = '' } = await parseBody(req);
    const suspiciousInput = hasSqlMetaChars(username) || hasSqlMetaChars(password);

    if (securityConfig.sqlMode === 'vulnerable') {
      // INTENTIONALLY VULNERABLE RAW SQL CONCATENATION (wrapped in SAVEPOINT to prevent accidental table drops)
      const rawQuery = `SELECT id, username, full_name, email, role, department, id_number, is_active FROM users WHERE username = '${username}' AND legacy_plain_password = '${password}' AND is_active = 1`;
      db.exec('SAVEPOINT login_vuln_sp');
      try {
        const matched = db.prepare(rawQuery).all();
        db.exec('ROLLBACK TO login_vuln_sp');
        db.exec('RELEASE login_vuln_sp');

        if (!matched.length) {
          logAudit(username, 'Unauthenticated', 'LOGIN_FAILED', '/api/auth/login', suspiciousInput ? 'SQLI_ATTEMPT' : '401_FAIL', ip, `Failed login on vulnerable endpoint. Executed SQL: ${rawQuery}`);
          return json(res, 401, {
            error: 'Invalid credentials',
            message: 'Invalid username or password.',
            debugSql: rawQuery
          });
        }

        const user = matched[0];
        const token = crypto.randomBytes(24).toString('hex');
        sessions.set(token, { userId: user.id, username: user.username, loginTime: new Date().toISOString() });

        logAudit(
          user.username,
          user.role,
          suspiciousInput ? 'SQLI_LOGIN_BYPASS' : 'LOGIN_SUCCESS',
          '/api/auth/login',
          suspiciousInput ? 'ALERT_SQLI' : '200_OK',
          ip,
          suspiciousInput
            ? `SQL Injection bypassed authentication! Input "${username}" logged into account "${user.username}" (${user.role}). SQL: ${rawQuery}`
            : `User "${user.username}" signed in (Vulnerable SQL mode).`
        );

        return json(res, 200, {
          ok: true,
          token,
          sqlModeUsed: 'vulnerable',
          executedSql: rawQuery,
          user: {
            id: user.id,
            username: user.username,
            fullName: user.full_name,
            email: user.email,
            role: user.role,
            department: user.department,
            idNumber: user.id_number,
            permissions: getPermissionsForRole(user.role)
          }
        });
      } catch (err) {
        try {
          db.exec('ROLLBACK TO login_vuln_sp');
          db.exec('RELEASE login_vuln_sp');
        } catch {}
        logAudit(username, 'Unauthenticated', 'SQL_ERROR', '/api/auth/login', '500_SQL_ERR', ip, `Database syntax error from unescaped login input: ${err.message}`);
        return json(res, 500, {
          error: 'Database Query Error',
          message: `SQLite Error: ${err.message}`,
          debugSql: rawQuery
        });
      }
    } else {
      // PATCHED: PARAMETERIZED QUERY (?) + SALTED SCRYPT HASH VERIFICATION
      const paramSql = 'SELECT id, username, full_name, email, role, department, id_number, password_hash, is_active FROM users WHERE username = ? AND is_active = 1';
      const user = db.prepare(paramSql).get(String(username));
      const valid = user ? verifyPassword(String(password), user.password_hash) : false;

      if (!user || !valid) {
        logAudit(
          String(username).slice(0, 48),
          'Unauthenticated',
          suspiciousInput ? 'SQLI_BLOCKED_LOGIN' : 'LOGIN_FAILED',
          '/api/auth/login',
          suspiciousInput ? 'BLOCKED_PARAM' : '401_FAIL',
          ip,
          suspiciousInput
            ? `Parameterized query safely rejected SQL meta-characters in username "${username}".`
            : `Invalid username or password for "${username}".`
        );
        return json(res, 401, {
          error: 'Invalid credentials',
          message: 'Invalid username or password.'
        });
      }

      const token = crypto.randomBytes(24).toString('hex');
      sessions.set(token, { userId: user.id, username: user.username, loginTime: new Date().toISOString() });

      logAudit(user.username, user.role, 'LOGIN_SUCCESS', '/api/auth/login', '200_OK', ip, `Authenticated "${user.username}" (${user.role}) via parameterized query + scrypt hash.`);

      return json(res, 200, {
        ok: true,
        token,
        sqlModeUsed: 'parameterized',
        user: {
          id: user.id,
          username: user.username,
          fullName: user.full_name,
          email: user.email,
          role: user.role,
          department: user.department,
          idNumber: user.id_number,
          permissions: getPermissionsForRole(user.role)
        }
      });
    }
  }

  if (req.method === 'POST' && pathname === '/api/auth/logout') {
    const sess = getSession(req);
    if (sess) {
      sessions.delete(sess.token);
      logAudit(sess.username, sess.role, 'LOGOUT', '/api/auth/logout', '200_OK', ip, `User "${sess.username}" signed out.`);
    }
    return json(res, 200, { ok: true });
  }

  if (req.method === 'GET' && pathname === '/api/auth/me') {
    const sess = getSession(req);
    if (!sess) return json(res, 401, { authenticated: false });
    const rawUser = db.prepare('SELECT encrypted_ssn_or_aid FROM users WHERE id = ?').get(sess.userId);
    return json(res, 200, {
      authenticated: true,
      user: {
        ...sess,
        token: undefined,
        decryptedRecord: rawUser ? decryptField(rawUser.encrypted_ssn_or_aid) : '',
        permissions: getPermissionsForRole(sess.role)
      },
      config: securityConfig
    });
  }

  // --- COURSE CATALOG & SEARCH (Supports Vulnerable vs Parameterized SQL testing!) ---
  if (req.method === 'GET' && pathname === '/api/courses') {
    const sess = requirePermission(req, res, 'courses:view', 'GET /api/courses');
    if (!sess) return;

    const search = urlObj.searchParams.get('q') || '';
    const suspicious = hasSqlMetaChars(search);

    if (!search) {
      const rows = db.prepare(`
        SELECT c.id, c.code, c.title, c.units, c.instructor_name, c.schedule, c.room, c.capacity,
               (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id AND e.status != 'Rejected') AS enrolled_count
        FROM courses c ORDER BY c.code ASC
      `).all();
      return json(res, 200, { courses: rows, sqlModeUsed: securityConfig.sqlMode });
    }

    if (securityConfig.sqlMode === 'vulnerable') {
      // INTENTIONALLY VULNERABLE SEARCH (8 selected columns: id, code, title, units, instructor_name, schedule, room, capacity)
      const rawSql = `SELECT id, code, title, units, instructor_name, schedule, room, capacity FROM courses WHERE code LIKE '%${search}%' OR title LIKE '%${search}%' OR instructor_name LIKE '%${search}%'`;
      db.exec('SAVEPOINT search_vuln_sp');
      try {
        const rows = db.prepare(rawSql).all();
        db.exec('ROLLBACK TO search_vuln_sp');
        db.exec('RELEASE search_vuln_sp');

        if (suspicious) {
          logAudit(sess.username, sess.role, 'SQLI_COURSE_SEARCH', 'GET /api/courses', 'ALERT_SQLI', ip, `Suspicious search query executed in vulnerable mode (${rows.length} rows): ${search}`);
        }
        return json(res, 200, { courses: rows, sqlModeUsed: 'vulnerable', executedSql: rawSql });
      } catch (err) {
        try {
          db.exec('ROLLBACK TO search_vuln_sp');
          db.exec('RELEASE search_vuln_sp');
        } catch {}
        logAudit(sess.username, sess.role, 'SQL_ERROR', 'GET /api/courses', '500_SQL_ERR', ip, `SQL error in course search: ${err.message} | Input: ${search}`);
        return json(res, 500, { error: 'Database Search Error', message: `SQLite Error: ${err.message}`, executedSql: rawSql });
      }
    } else {
      // PATCHED PARAMETERIZED SEARCH
      const paramSql = `
        SELECT c.id, c.code, c.title, c.units, c.instructor_name, c.schedule, c.room, c.capacity,
               (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id AND e.status != 'Rejected') AS enrolled_count
        FROM courses c
        WHERE c.code LIKE ? OR c.title LIKE ? OR c.instructor_name LIKE ?
        ORDER BY c.code ASC
      `;
      const likeTerm = `%${search}%`;
      const rows = db.prepare(paramSql).all(likeTerm, likeTerm, likeTerm);
      if (suspicious) {
        logAudit(sess.username, sess.role, 'SQLI_BLOCKED_SEARCH', 'GET /api/courses', 'BLOCKED_PARAM', ip, `Parameterized search neutralized SQL meta-characters in query: "${search}".`);
      }
      return json(res, 200, { courses: rows, sqlModeUsed: 'parameterized' });
    }
  }

  // --- STUDENT: MY ENROLLMENTS (VIEW, ENROLL, DROP) ---
  if (req.method === 'GET' && pathname === '/api/enrollments/mine') {
    const sess = requirePermission(req, res, 'enrollment:self', 'GET /api/enrollments/mine');
    if (!sess) return;

    const rows = db.prepare(`
      SELECT e.id, e.course_id, e.term, e.status, e.updated_at,
             c.code, c.title, c.units, c.instructor_name, c.schedule, c.room
      FROM enrollments e
      JOIN courses c ON c.id = e.course_id
      WHERE e.student_id = ?
      ORDER BY c.code ASC
    `).all(sess.userId);
    return json(res, 200, { enrollments: rows });
  }

  if (req.method === 'POST' && pathname === '/api/enrollments') {
    const sess = requirePermission(req, res, 'enrollment:self', 'POST /api/enrollments');
    if (!sess) return;

    const { courseId } = await parseBody(req);
    const course = db.prepare('SELECT * FROM courses WHERE id = ?').get(Number(courseId));
    if (!course) return json(res, 404, { error: 'Course not found' });

    const existing = db.prepare('SELECT * FROM enrollments WHERE student_id = ? AND course_id = ?').get(sess.userId, course.id);
    if (existing) {
      return json(res, 400, { error: 'Already registered', message: `You already have an enrollment record for ${course.code} (${existing.status}).` });
    }

    const now = new Date().toISOString();
    const info = db.prepare(`
      INSERT INTO enrollments (student_id, course_id, status, midterm_grade, final_grade, remarks, integrity_hash, updated_at)
      VALUES (?, ?, 'Pending', NULL, NULL, 'Awaiting Registrar', 'PENDING', ?)
    `).run(sess.userId, course.id, now);

    const newId = Number(info.lastInsertRowid);
    const hash = signGradeIntegrity(newId, sess.userId, course.id, null, null);
    db.prepare('UPDATE enrollments SET integrity_hash = ? WHERE id = ?').run(hash, newId);

    logAudit(sess.username, sess.role, 'ENROLL_REQUEST', `course:${course.code}`, '200_OK', ip, `Student requested enrollment in ${course.code} (${course.title}).`);
    return json(res, 201, { ok: true, message: `Submitted enrollment request for ${course.code}. Status: Pending Registrar Approval.` });
  }

  if (req.method === 'DELETE' && pathname.startsWith('/api/enrollments/')) {
    const sess = requirePermission(req, res, 'enrollment:self', 'DELETE /api/enrollments/:id');
    if (!sess) return;

    const enrId = Number(pathname.split('/').pop());
    const row = db.prepare(`
      SELECT e.*, c.code FROM enrollments e JOIN courses c ON c.id = e.course_id WHERE e.id = ?
    `).get(enrId);

    if (!row || row.student_id !== sess.userId) {
      logAudit(sess.username, sess.role, 'IDOR_BLOCKED', `enrollment:${enrId}`, '403_FORBIDDEN', ip, `Blocked attempt to drop another student's or non-existent enrollment #${enrId}.`);
      return json(res, 403, { error: 'Forbidden', message: 'You can only drop your own pending enrollments.' });
    }
    if (row.status !== 'Pending') {
      return json(res, 400, { error: 'Cannot drop', message: 'Approved enrollments require Registrar withdrawal.' });
    }

    db.prepare('DELETE FROM enrollments WHERE id = ?').run(enrId);
    logAudit(sess.username, sess.role, 'ENROLL_DROP', `course:${row.code}`, '200_OK', ip, `Dropped pending course ${row.code}.`);
    return json(res, 200, { ok: true, message: `Dropped pending enrollment in ${row.code}.` });
  }

  // --- STUDENT: MY GRADES (Confidentiality + Integrity Verification) ---
  if (req.method === 'GET' && pathname === '/api/my-grades') {
    const sess = requirePermission(req, res, 'grades:view_own', 'GET /api/my-grades');
    if (!sess) return;

    const rows = db.prepare(`
      SELECT e.id, e.student_id, e.course_id, e.term, e.status, e.midterm_grade, e.final_grade, e.remarks, e.integrity_hash,
             c.code, c.title, c.units, c.instructor_name
      FROM enrollments e
      JOIN courses c ON c.id = e.course_id
      WHERE e.student_id = ? AND e.status = 'Approved'
      ORDER BY c.code ASC
    `).all(sess.userId);

    const verified = rows.map((r) => {
      const expected = signGradeIntegrity(r.id, r.student_id, r.course_id, r.midterm_grade, r.final_grade);
      return { ...r, integrityValid: r.integrity_hash === expected };
    });

    return json(res, 200, { grades: verified });
  }

  // --- INSTRUCTOR / REGISTRAR: CLASS ROSTER ---
  if (req.method === 'GET' && pathname === '/api/roster') {
    const sess = requirePermission(req, res, 'roster:view', 'GET /api/roster');
    if (!sess) return;

    const courseId = urlObj.searchParams.get('courseId');
    const baseSql = `
      SELECT e.id AS enrollment_id, e.student_id, e.course_id, e.status, e.midterm_grade, e.final_grade, e.remarks, e.integrity_hash,
             u.username AS student_username, u.full_name AS student_name, u.id_number, u.department,
             c.code AS course_code, c.title AS course_title
      FROM enrollments e
      JOIN users u ON u.id = e.student_id
      JOIN courses c ON c.id = e.course_id
      ${courseId ? 'WHERE e.course_id = ?' : ''}
      ORDER BY c.code ASC, u.full_name ASC
    `;
    const rows = courseId ? db.prepare(baseSql).all(Number(courseId)) : db.prepare(baseSql).all();
    const withIntegrity = rows.map((r) => ({
      ...r,
      integrityValid: r.integrity_hash === signGradeIntegrity(r.enrollment_id, r.student_id, r.course_id, r.midterm_grade, r.final_grade)
    }));
    return json(res, 200, { roster: withIntegrity });
  }

  // --- INSTRUCTOR: SUBMIT / ENCODE GRADES ---
  if (req.method === 'POST' && pathname === '/api/grades') {
    const sess = requirePermission(req, res, 'grades:submit', 'POST /api/grades');
    if (!sess) return;

    const { enrollmentId, midtermGrade, finalGrade } = await parseBody(req);
    const enr = db.prepare(`
      SELECT e.*, u.full_name AS student_name, c.code AS course_code
      FROM enrollments e
      JOIN users u ON u.id = e.student_id
      JOIN courses c ON c.id = e.course_id
      WHERE e.id = ?
    `).get(Number(enrollmentId));

    if (!enr) return json(res, 404, { error: 'Enrollment record not found' });
    if (enr.status !== 'Approved') {
      return json(res, 400, { error: 'Enrollment not approved', message: 'Grades can only be submitted for Registrar-approved enrollments.' });
    }

    const mid = midtermGrade ? String(midtermGrade).trim() : null;
    const fin = finalGrade ? String(finalGrade).trim() : null;
    let remarks = 'In Progress';
    if (fin) {
      const num = parseFloat(fin);
      remarks = !Number.isNaN(num) && num <= 3.0 ? 'Passed' : 'Failed / INC';
    }

    const hash = signGradeIntegrity(enr.id, enr.student_id, enr.course_id, mid, fin);
    db.prepare(`
      UPDATE enrollments
      SET midterm_grade = ?, final_grade = ?, remarks = ?, integrity_hash = ?, updated_at = ?
      WHERE id = ?
    `).run(mid, fin, remarks, hash, new Date().toISOString(), enr.id);

    logAudit(sess.username, sess.role, 'GRADE_SUBMIT', `${enr.course_code}:${enr.student_name}`, '200_OK', ip, `Submitted grades (Midterm: ${mid || '-'}, Final: ${fin || '-'}) with HMAC seal ${hash.slice(0, 10)}.`);
    return json(res, 200, { ok: true, message: `Saved grades for ${enr.student_name} (${enr.course_code}).` });
  }

  // --- REGISTRAR: ENROLLMENT APPROVALS & MASTER RECORDS ---
  if (req.method === 'GET' && pathname === '/api/registrar/enrollments') {
    const sess = requirePermission(req, res, 'enrollment:approve', 'GET /api/registrar/enrollments');
    if (!sess) return;

    const rows = db.prepare(`
      SELECT e.id, e.status, e.term, e.updated_at,
             u.full_name AS student_name, u.id_number, u.department,
             c.code AS course_code, c.title AS course_title, c.units, c.schedule
      FROM enrollments e
      JOIN users u ON u.id = e.student_id
      JOIN courses c ON c.id = e.course_id
      ORDER BY CASE e.status WHEN 'Pending' THEN 0 WHEN 'Approved' THEN 1 ELSE 2 END, e.id DESC
    `).all();
    return json(res, 200, { enrollments: rows });
  }

  if (req.method === 'POST' && pathname === '/api/registrar/enrollments') {
    const sess = requirePermission(req, res, 'enrollment:approve', 'POST /api/registrar/enrollments');
    if (!sess) return;

    const { enrollmentId, decision } = await parseBody(req);
    if (!['Approved', 'Rejected'].includes(decision)) {
      return json(res, 400, { error: 'Decision must be Approved or Rejected' });
    }

    const enr = db.prepare(`
      SELECT e.*, u.full_name AS student_name, c.code AS course_code
      FROM enrollments e JOIN users u ON u.id = e.student_id JOIN courses c ON c.id = e.course_id
      WHERE e.id = ?
    `).get(Number(enrollmentId));
    if (!enr) return json(res, 404, { error: 'Enrollment not found' });

    const remarks = decision === 'Approved' ? 'Enrolled' : 'Rejected by Registrar';
    db.prepare('UPDATE enrollments SET status = ?, remarks = ?, updated_at = ? WHERE id = ?').run(
      decision,
      remarks,
      new Date().toISOString(),
      enr.id
    );

    logAudit(sess.username, sess.role, `ENROLL_${decision.toUpperCase()}`, `${enr.course_code}:${enr.student_name}`, '200_OK', ip, `Registrar marked ${enr.student_name}'s registration in ${enr.course_code} as ${decision}.`);
    return json(res, 200, { ok: true, message: `${enr.student_name} (${enr.course_code}) marked as ${decision}.` });
  }

  if (req.method === 'GET' && pathname === '/api/registrar/records') {
    const sess = requirePermission(req, res, 'records:view_all', 'GET /api/registrar/records');
    if (!sess) return;

    const students = db.prepare("SELECT id, username, full_name, email, department, id_number, encrypted_ssn_or_aid FROM users WHERE role = 'Student' ORDER BY full_name ASC").all();
    const allEnrollments = db.prepare(`
      SELECT e.*, c.code, c.title, c.units
      FROM enrollments e JOIN courses c ON c.id = e.course_id
      ORDER BY c.code ASC
    `).all();

    const records = students.map((s) => {
      const subs = allEnrollments
        .filter((e) => e.student_id === s.id)
        .map((e) => {
          const expected = signGradeIntegrity(e.id, e.student_id, e.course_id, e.midterm_grade, e.final_grade);
          return { ...e, integrityValid: e.integrity_hash === expected };
        });
      return {
        ...s,
        encrypted_ssn_or_aid: undefined,
        decryptedFinancialRecord: decryptField(s.encrypted_ssn_or_aid),
        subjects: subs
      };
    });

    logAudit(sess.username, sess.role, 'RECORDS_VIEW', 'GET /api/registrar/records', '200_OK', ip, `Registrar accessed master student records (${records.length} students; decrypted financial/aid fields).`);
    return json(res, 200, { records });
  }

  // --- ADMIN: USER ACCOUNTS & AT-REST ENCRYPTION STORAGE VIEW ---
  if (req.method === 'GET' && pathname === '/api/admin/users') {
    const sess = requirePermission(req, res, 'users:manage', 'GET /api/admin/users');
    if (!sess) return;

    const users = db.prepare(`
      SELECT id, username, full_name, email, role, department, id_number, password_hash, encrypted_ssn_or_aid, is_active
      FROM users ORDER BY id ASC
    `).all();
    return json(res, 200, { users });
  }

  if (req.method === 'POST' && pathname === '/api/admin/users') {
    const sess = requirePermission(req, res, 'users:manage', 'POST /api/admin/users');
    if (!sess) return;

    const body = await parseBody(req);

    if (body.action === 'toggleActive') {
      const target = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(body.userId));
      if (!target) return json(res, 404, { error: 'User not found' });
      if (target.id === sess.userId) return json(res, 400, { error: 'Cannot lock your own active Admin account.' });

      const nextActive = target.is_active ? 0 : 1;
      db.prepare('UPDATE users SET is_active = ? WHERE id = ?').run(nextActive, target.id);
      logAudit(sess.username, sess.role, nextActive ? 'USER_UNLOCKED' : 'USER_LOCKED', `user:${target.username}`, '200_OK', ip, `Set account "${target.username}" active=${nextActive}.`);
      return json(res, 200, { ok: true, message: `Account ${target.username} ${nextActive ? 'enabled' : 'locked'}.` });
    }

    if (body.action === 'changeRole') {
      const validRoles = ['Student', 'Instructor', 'Registrar', 'Admin'];
      if (!validRoles.includes(body.role)) return json(res, 400, { error: 'Invalid role' });
      const target = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(body.userId));
      if (!target) return json(res, 404, { error: 'User not found' });
      db.prepare('UPDATE users SET role = ? WHERE id = ?').run(body.role, target.id);
      logAudit(sess.username, sess.role, 'USER_ROLE_CHANGE', `user:${target.username}`, '200_OK', ip, `Changed role of "${target.username}" from ${target.role} to ${body.role}.`);
      return json(res, 200, { ok: true, message: `Updated ${target.username}'s role to ${body.role}.` });
    }

    // Create new user
    const { username, fullName, email, role, department, idNumber, password, confidentialAid } = body;
    if (!username || !fullName || !password || !['Student', 'Instructor', 'Registrar', 'Admin'].includes(role)) {
      return json(res, 400, { error: 'Missing required fields (username, fullName, password, role).' });
    }
    try {
      db.prepare(`
        INSERT INTO users (username, full_name, email, role, department, id_number, password_hash, legacy_plain_password, encrypted_ssn_or_aid)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        String(username).trim(),
        String(fullName).trim(),
        String(email || `${username}@greenfield.edu.local`).trim(),
        role,
        String(department || 'General').trim(),
        String(idNumber || `ID-${Date.now().toString().slice(-5)}`).trim(),
        hashPassword(String(password)),
        String(password),
        encryptField(String(confidentialAid || 'Standard Record'))
      );
      logAudit(sess.username, sess.role, 'USER_CREATED', `user:${username}`, '200_OK', ip, `Created ${role} account "${username}" with scrypt hash & AES-256-GCM encrypted record.`);
      return json(res, 201, { ok: true, message: `Created user "${username}" (${role}).` });
    } catch (err) {
      return json(res, 400, { error: 'Could not create user (username may already exist).' });
    }
  }

  // --- ADMIN: ROLE & PERMISSION MATRIX MANAGEMENT ---
  if (req.method === 'GET' && pathname === '/api/admin/permissions') {
    const sess = requirePermission(req, res, 'permissions:manage', 'GET /api/admin/permissions');
    if (!sess) return;

    const matrix = db.prepare('SELECT * FROM role_permissions ORDER BY id ASC').all();
    return json(res, 200, { matrix });
  }

  if (req.method === 'POST' && pathname === '/api/admin/permissions') {
    const sess = requirePermission(req, res, 'permissions:manage', 'POST /api/admin/permissions');
    if (!sess) return;

    const { permissionKey, role } = await parseBody(req);
    const validRoles = ['Student', 'Instructor', 'Registrar', 'Admin'];
    if (!validRoles.includes(role)) return json(res, 400, { error: 'Invalid role' });

    // Prevent Admin from locking themselves out of permissions:manage
    if (permissionKey === 'permissions:manage' && role === 'Admin') {
      return json(res, 400, { error: 'Safety check: Admin cannot revoke own permissions:manage access.' });
    }

    const row = db.prepare('SELECT * FROM role_permissions WHERE permission_key = ?').get(permissionKey);
    if (!row) return json(res, 404, { error: 'Permission not found' });

    const nextVal = row[role] === 1 ? 0 : 1;
    db.prepare(`UPDATE role_permissions SET ${role} = ? WHERE permission_key = ?`).run(nextVal, permissionKey);
    logAudit(sess.username, sess.role, 'MATRIX_UPDATED', `${role}:${permissionKey}`, '200_OK', ip, `Set permission "${permissionKey}" for role "${role}" to ${nextVal ? 'ALLOW' : 'DENY'}.`);
    return json(res, 200, { ok: true, allowed: nextVal === 1 });
  }

  // --- ADMIN: SECURITY AUDIT LOGS & GRADE TAMPER TEST ---
  if (req.method === 'GET' && pathname === '/api/admin/audit-logs') {
    const sess = requirePermission(req, res, 'audit:view', 'GET /api/admin/audit-logs');
    if (!sess) return;

    const logs = db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100').all();
    return json(res, 200, { logs });
  }

  // Subtle test helper to simulate direct external DB file tampering on Enrollment #3 (Ana Garcia - CS302)
  if (req.method === 'POST' && pathname === '/api/test-tamper-grade') {
    const { restore } = await parseBody(req);
    if (restore) {
      const cleanHash = signGradeIntegrity(3, 5, 1, '2.00', '2.25');
      db.prepare('UPDATE enrollments SET final_grade = ?, integrity_hash = ? WHERE id = 3').run('2.25', cleanHash);
      logAudit('DB_RECOVERY', 'System', 'INTEGRITY_RESTORE', 'enrollments#3', '200_OK', ip, 'Restored valid grade (2.25) and HMAC seal for Enrollment #3.');
    } else {
      // Modify grade on disk WITHOUT recalculating HMAC integrity_hash!
      db.prepare("UPDATE enrollments SET final_grade = '1.00' WHERE id = 3").run();
      logAudit('EXTERNAL_SQLITE_EDIT', 'Unknown', 'DIRECT_DB_EDIT', 'enrollments#3', 'ALERT_INTEGRITY', ip, 'Enrollment #3 final_grade altered to 1.00 outside application without valid HMAC signature!');
    }
    return json(res, 200, { ok: true });
  }

  return json(res, 404, { error: 'Endpoint not found' });
}

// ============================================================================
// STATIC FILE SERVER
// ============================================================================

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

const server = http.createServer(async (req, res) => {
  try {
    const urlObj = new URL(req.url, `http://${HOST}:${PORT}`);
    if (urlObj.pathname.startsWith('/api/')) {
      return await handleApi(req, res, urlObj);
    }

    const rel = urlObj.pathname === '/' ? 'index.html' : urlObj.pathname.replace(/^\/+/, '');
    const filePath = path.resolve(PUBLIC_DIR, rel);
    if (!filePath.startsWith(path.resolve(PUBLIC_DIR))) {
      res.writeHead(403);
      return res.end('Forbidden');
    }

    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404);
      return res.end('Not Found');
    }

    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff'
    });
    fs.createReadStream(filePath).pipe(res);
  } catch (err) {
    json(res, 500, { error: 'Internal Server Error', message: err.message });
  }
});

server.listen(PORT, HOST, () => {
  console.log('===================================================================');
  console.log(' GREENFIELD UNIVERSITY — ENROLLMENT PORTAL (LOCAL TEST SYSTEM)');
  console.log(` Portal URL : http://${HOST}:${PORT}`);
  console.log(' Database   : enrollment.db (SQLite)');
  console.log(' Accounts   : student/student123 | instructor/inst123');
  console.log('              registrar/reg123   | admin/admin123');
  console.log('===================================================================');
});
