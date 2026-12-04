/**
 * End-to-End Automated Test Suite for Greenfield University Dummy Enrollment System
 */
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const path = require('node:path');

const TEST_PORT = 3457;
const BASE = `http://127.0.0.1:${TEST_PORT}`;

async function req(endpoint, method = 'GET', body = null, token = null) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers['Authorization'] = `Bearer ${token}`;
  const res = await fetch(`${BASE}${endpoint}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : null
  });
  const json = await res.json();
  return { status: res.status, json };
}

async function main() {
  const proc = spawn(process.execPath, ['--no-warnings', path.join(__dirname, 'server.js')], {
    env: { ...process.env, PORT: String(TEST_PORT) },
    stdio: ['ignore', 'pipe', 'pipe']
  });

  await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Server startup timed out')), 6000);
    proc.stdout.on('data', (d) => {
      if (d.toString().includes('Portal URL')) {
        clearTimeout(t);
        resolve();
      }
    });
    proc.stderr.on('data', (d) => console.error(d.toString()));
  });

  try {
    // 1. Unauthenticated request blocked with 401
    const unauth = await req('/api/courses');
    assert.equal(unauth.status, 401);

    // 2. Student workflow + 403 Forbidden checks
    const stuLogin = await req('/api/auth/login', 'POST', { username: 'student', password: 'student123' });
    assert.equal(stuLogin.status, 200);
    const stuToken = stuLogin.json.token;

    // Student enrolls in IT204 (courseId = 3)
    const enrollRes = await req('/api/enrollments', 'POST', { courseId: 3 }, stuToken);
    assert.equal(enrollRes.status, 201);

    // Student tries to access Admin Users & Instructor Grade Submit -> 403 Forbidden
    const stuTryAdmin = await req('/api/admin/users', 'GET', null, stuToken);
    assert.equal(stuTryAdmin.status, 403);
    const stuTryGrades = await req('/api/grades', 'POST', { enrollmentId: 1, finalGrade: '1.00' }, stuToken);
    assert.equal(stuTryGrades.status, 403);

    // 3. Registrar workflow: Approve Student's new enrollment + check 403 on Admin route
    const regLogin = await req('/api/auth/login', 'POST', { username: 'registrar', password: 'reg123' });
    assert.equal(regLogin.status, 200);
    const regToken = regLogin.json.token;

    const regList = await req('/api/registrar/enrollments', 'GET', null, regToken);
    const pendingItem = regList.json.enrollments.find((e) => e.student_name === 'Juan Dela Cruz' && e.course_code === 'IT204');
    assert.ok(pendingItem, 'Expected pending IT204 enrollment for Juan');

    const approveRes = await req('/api/registrar/enrollments', 'POST', { enrollmentId: pendingItem.id, decision: 'Approved' }, regToken);
    assert.equal(approveRes.status, 200);

    const regTryPerms = await req('/api/admin/permissions', 'GET', null, regToken);
    assert.equal(regTryPerms.status, 403);

    // 4. Instructor workflow: Submit grades for newly approved enrollment
    const instLogin = await req('/api/auth/login', 'POST', { username: 'instructor', password: 'inst123' });
    assert.equal(instLogin.status, 200);
    const instToken = instLogin.json.token;

    const gradeRes = await req('/api/grades', 'POST', {
      enrollmentId: pendingItem.id,
      midtermGrade: '1.50',
      finalGrade: '1.25'
    }, instToken);
    assert.equal(gradeRes.status, 200);

    // 5. Student verifies new grade & HMAC integrity
    const myGrades = await req('/api/my-grades', 'GET', null, stuToken);
    assert.equal(myGrades.status, 200);
    const it204Grade = myGrades.json.grades.find((g) => g.code === 'IT204');
    assert.equal(it204Grade.final_grade, '1.25');
    assert.equal(it204Grade.integrityValid, true);

    // 6. Test SQL Injection in Vulnerable Mode (Login Bypass & Course Search UNION)
    await req('/api/test-config', 'POST', { sqlMode: 'vulnerable' });

    const sqliLoginBypass = await req('/api/auth/login', 'POST', { username: "admin' --", password: 'wrong' });
    assert.equal(sqliLoginBypass.status, 200);
    assert.equal(sqliLoginBypass.json.user.role, 'Admin');

    const unionQuery = "' UNION SELECT id, username, full_name, role, email, department, password_hash, encrypted_ssn_or_aid FROM users --";
    const sqliSearchVuln = await req(`/api/courses?q=${encodeURIComponent(unionQuery)}`, 'GET', null, stuToken);
    assert.equal(sqliSearchVuln.status, 200);
    assert.ok(sqliSearchVuln.json.courses.length >= 5, 'Expected UNION SELECT to leak users rows in vulnerable mode');

    // 7. Switch to Parameterized SQL Mode & verify exact same attacks fail!
    await req('/api/test-config', 'POST', { sqlMode: 'parameterized' });

    const sqliLoginBlocked = await req('/api/auth/login', 'POST', { username: "admin' --", password: 'wrong' });
    assert.equal(sqliLoginBlocked.status, 401);

    const sqliSearchSafe = await req(`/api/courses?q=${encodeURIComponent(unionQuery)}`, 'GET', null, stuToken);
    assert.equal(sqliSearchSafe.status, 200);
    assert.equal(sqliSearchSafe.json.courses.length, 0);

    // 8. Admin verifies Role Matrix & Audit Logs
    const admLogin = await req('/api/auth/login', 'POST', { username: 'admin', password: 'admin123' });
    assert.equal(admLogin.status, 200);
    const admToken = admLogin.json.token;

    const matrixRes = await req('/api/admin/permissions', 'GET', null, admToken);
    assert.equal(matrixRes.status, 200);
    assert.equal(matrixRes.json.matrix.length, 10);

    const logsRes = await req('/api/admin/audit-logs', 'GET', null, admToken);
    assert.equal(logsRes.status, 200);
    assert.ok(logsRes.json.logs.length >= 10);

    // 9. Reset DB to clean seed state (and default vulnerable mode ready for manual testing)
    await req('/api/test-config', 'POST', { sqlMode: 'vulnerable' });
    const resetRes = await req('/api/test-reset', 'POST');
    assert.equal(resetRes.status, 200);

    console.log('✅ ALL ENROLLMENT PORTAL & SECURITY TESTS PASSED!');
  } finally {
    proc.kill();
  }
}

main().catch((err) => {
  console.error('❌ Verification failed:', err);
  process.exit(1);
});
