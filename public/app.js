/**
 * GREENFIELD UNIVERSITY — ENROLLMENT PORTAL FRONTEND
 * Real SPA portal with role-based menus, URL hash routing (so manual route
 * access can be tested for 403 Forbidden), full enrollment/approval/grading
 * workflows, Admin RBAC Matrix & Audit Logs, and subtle SQL mode switch.
 */

let token = localStorage.getItem('gu_portal_token') || null;
let currentUser = null;
let testConfig = { sqlMode: 'vulnerable', rateLimitEnabled: true };

function esc(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function api(path, method = 'GET', body = null) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers['Authorization'] = `Bearer ${token}`;
  const res = await fetch(path, {
    method,
    headers,
    body: body ? JSON.stringify(body) : null
  });
  let data = {};
  try {
    data = await res.json();
  } catch {}
  return { status: res.status, ok: res.ok, ...data };
}

// Navigation definitions mapped to permissions
const NAV_ITEMS = [
  { hash: '#/catalog', label: 'Course Catalog', perm: 'courses:view', group: 'Academic' },
  { hash: '#/my-enrollment', label: 'My Enrollment', perm: 'enrollment:self', group: 'Student' },
  { hash: '#/my-grades', label: 'My Grades', perm: 'grades:view_own', group: 'Student' },
  { hash: '#/roster', label: 'Class Roster', perm: 'roster:view', group: 'Faculty / Registrar' },
  { hash: '#/grades', label: 'Submit Grades', perm: 'grades:submit', group: 'Faculty / Registrar' },
  { hash: '#/approvals', label: 'Enrollment Approvals', perm: 'enrollment:approve', group: 'Faculty / Registrar' },
  { hash: '#/records', label: 'Student Master Records', perm: 'records:view_all', group: 'Faculty / Registrar' },
  { hash: '#/admin/users', label: 'User Accounts', perm: 'users:manage', group: 'Administration' },
  { hash: '#/admin/permissions', label: 'Role & Permission Matrix', perm: 'permissions:manage', group: 'Administration' },
  { hash: '#/admin/audit-logs', label: 'Audit Logs', perm: 'audit:view', group: 'Administration' },
  { hash: '#/profile', label: 'My Account Profile', perm: null, group: 'Account' }
];

function getDefaultRouteForRole(role) {
  if (role === 'Student') return '#/my-enrollment';
  if (role === 'Instructor') return '#/grades';
  if (role === 'Registrar') return '#/approvals';
  if (role === 'Admin') return '#/admin/permissions';
  return '#/catalog';
}

// ============================================================================
// SESSION & SHELL RENDERING
// ============================================================================

function syncTestBarUI() {
  document.getElementById('btnSqlVuln').classList.toggle('active', testConfig.sqlMode === 'vulnerable');
  document.getElementById('btnSqlParam').classList.toggle('active', testConfig.sqlMode === 'parameterized');
  document.getElementById('chkRateLimit').checked = Boolean(testConfig.rateLimitEnabled);
}

function showLoginScreen(alertMsg = '') {
  currentUser = null;
  document.getElementById('portalScreen').classList.add('hidden');
  document.getElementById('loginScreen').classList.remove('hidden');
  const alertEl = document.getElementById('loginAlert');
  if (alertMsg) {
    alertEl.className = 'alert alert-error';
    alertEl.textContent = alertMsg;
    alertEl.classList.remove('hidden');
  } else {
    alertEl.classList.add('hidden');
  }
}

function showPortalShell() {
  document.getElementById('loginScreen').classList.add('hidden');
  document.getElementById('portalScreen').classList.remove('hidden');

  document.getElementById('sidebarUserName').textContent = currentUser.fullName;
  document.getElementById('sidebarUserRole').textContent = currentUser.role;
  document.getElementById('sidebarUserId').textContent = currentUser.idNumber || '';
  document.getElementById('sidebarUserDept').textContent = currentUser.department || '';

  renderSidebar();
}

function renderSidebar() {
  const nav = document.getElementById('sidebarNav');
  const perms = new Set(currentUser.permissions || []);
  const activeHash = window.location.hash || '#/catalog';

  const visible = NAV_ITEMS.filter((item) => !item.perm || perms.has(item.perm));
  let lastGroup = '';
  let html = '';

  for (const item of visible) {
    if (item.group !== lastGroup) {
      html += `<div class="nav-section-label">${esc(item.group)}</div>`;
      lastGroup = item.group;
    }
    html += `
      <a href="${item.hash}" class="nav-link ${activeHash === item.hash ? 'active' : ''}">
        <span>${esc(item.label)}</span>
      </a>
    `;
  }
  nav.innerHTML = html;
}

function render403(res, attemptedRoute) {
  const main = document.getElementById('portalContent');
  main.innerHTML = `
    <div class="forbidden-box">
      <h3>403 Forbidden — Access Denied</h3>
      <p>${esc(res.message || 'Your role does not have permission to view this page.')}</p>
      <div style="margin-top:0.85rem; font-size:0.84rem; color:#475569;">
        <div><strong>Authenticated User:</strong> <code>${esc(currentUser?.username)}</code> (Role: <code>${esc(currentUser?.role)}</code>)</div>
        <div><strong>Attempted Route:</strong> <code>${esc(attemptedRoute)}</code></div>
        <div><strong>Required Permission:</strong> <code>${esc(res.requiredPermission || 'Restricted')}</code></div>
        <div style="margin-top:0.4rem; color:#991b1b;">This unauthorized access attempt has been recorded in the Security Audit Log.</div>
      </div>
    </div>
  `;
}

// ============================================================================
// ROUTE PAGES
// ============================================================================

async function routeToCurrentHash() {
  if (!currentUser) return;
  const hash = window.location.hash || getDefaultRouteForRole(currentUser.role);
  if (!window.location.hash) {
    window.location.hash = hash;
    return;
  }

  document.getElementById('currentRouteBadge').textContent = hash;
  renderSidebar();

  switch (hash) {
    case '#/catalog':
      return loadCatalogPage();
    case '#/my-enrollment':
      return loadMyEnrollmentPage();
    case '#/my-grades':
      return loadMyGradesPage();
    case '#/roster':
      return loadRosterPage();
    case '#/grades':
      return loadSubmitGradesPage();
    case '#/approvals':
      return loadApprovalsPage();
    case '#/records':
      return loadMasterRecordsPage();
    case '#/admin/users':
      return loadAdminUsersPage();
    case '#/admin/permissions':
      return loadAdminPermissionsPage();
    case '#/admin/audit-logs':
      return loadAdminAuditLogsPage();
    case '#/profile':
      return loadProfilePage();
    default:
      return loadCatalogPage();
  }
}

function setHeader(title, subtitle) {
  document.getElementById('pageTitle').textContent = title;
  document.getElementById('pageSubtitle').textContent = subtitle;
}

// 1. COURSE CATALOG (All Authenticated Roles — Searchable, tests SQLi vs Parameterized!)
async function loadCatalogPage(searchQuery = '') {
  setHeader('Course Catalog', 'Browse and search open subjects for 1st Semester, AY 2026–2027');
  const main = document.getElementById('portalContent');

  const qs = searchQuery ? `?q=${encodeURIComponent(searchQuery)}` : '';
  const res = await api(`/api/courses${qs}`);
  if (res.status === 401) return handleSessionExpired();
  if (res.status === 403) return render403(res, '#/catalog');

  const canEnroll = (currentUser.permissions || []).includes('enrollment:self');
  const courses = res.courses || [];

  main.innerHTML = `
    <div class="card">
      <form id="catalogSearchForm" class="search-bar">
        <input type="text" id="catalogSearchInput" value="${esc(searchQuery)}" placeholder="Search by course code, title, or instructor..." />
        <button type="submit" class="btn btn-primary">Search Courses</button>
        ${searchQuery ? '<button type="button" id="btnClearSearch" class="btn btn-outline">Clear</button>' : ''}
      </form>

      <div id="catalogFeedback"></div>
      ${
        !res.ok
          ? `<div class="alert alert-error"><strong>${esc(res.error)}:</strong> ${esc(res.message)}</div>`
          : ''
      }

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Code</th>
              <th>Course Title</th>
              <th>Units</th>
              <th>Instructor</th>
              <th>Schedule</th>
              <th>Room</th>
              <th>Capacity</th>
              ${canEnroll ? '<th>Action</th>' : ''}
            </tr>
          </thead>
          <tbody>
            ${
              courses.length === 0
                ? `<tr><td colspan="${canEnroll ? 8 : 7}" style="text-align:center; color:#64748b;">No matching courses found.</td></tr>`
                : courses
                    .map(
                      (c) => `
                  <tr>
                    <td><strong>${esc(c.code)}</strong></td>
                    <td>${esc(c.title)}</td>
                    <td>${esc(c.units)}</td>
                    <td>${esc(c.instructor_name)}</td>
                    <td>${esc(c.schedule)}</td>
                    <td>${esc(c.room)}</td>
                    <td>${c.enrolled_count !== undefined ? `${esc(c.enrolled_count)} / ` : ''}${esc(c.capacity)}</td>
                    ${
                      canEnroll
                        ? `<td><button class="btn btn-primary btn-sm" data-enroll-course="${esc(c.id)}">Enroll</button></td>`
                        : ''
                    }
                  </tr>
                `
                    )
                    .join('')
            }
          </tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById('catalogSearchForm').addEventListener('submit', (e) => {
    e.preventDefault();
    loadCatalogPage(document.getElementById('catalogSearchInput').value);
  });

  const clearBtn = document.getElementById('btnClearSearch');
  if (clearBtn) clearBtn.addEventListener('click', () => loadCatalogPage(''));

  main.querySelectorAll('[data-enroll-course]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const courseId = Number(btn.getAttribute('data-enroll-course'));
      const r = await api('/api/enrollments', 'POST', { courseId });
      const fb = document.getElementById('catalogFeedback');
      fb.innerHTML = `<div class="alert ${r.ok ? 'alert-success' : 'alert-error'}">${esc(r.message || r.error)}</div>`;
    });
  });
}

// 2. STUDENT: MY ENROLLMENT
async function loadMyEnrollmentPage() {
  setHeader('My Enrollment', 'Manage your registered subjects and add courses');
  const main = document.getElementById('portalContent');

  const res = await api('/api/enrollments/mine');
  if (res.status === 401) return handleSessionExpired();
  if (res.status === 403) return render403(res, '#/my-enrollment');

  const coursesRes = await api('/api/courses');
  const enrolledIds = new Set((res.enrollments || []).map((e) => e.course_id));
  const availableCourses = (coursesRes.courses || []).filter((c) => !enrolledIds.has(c.id));

  main.innerHTML = `
    <div id="enrollPageAlert"></div>

    <div class="card">
      <div class="card-title-row">
        <h3>Add Subject to Study Load</h3>
      </div>
      <form id="quickEnrollForm" style="display:flex; gap:0.65rem; flex-wrap:wrap;">
        <select id="selectCourseToAdd" style="flex:1; min-width:260px;">
          ${
            availableCourses.length
              ? availableCourses
                  .map((c) => `<option value="${c.id}">${esc(c.code)} — ${esc(c.title)} (${esc(c.schedule)})</option>`)
                  .join('')
              : '<option value="">All offered subjects already in your list</option>'
          }
        </select>
        <button type="submit" class="btn btn-primary" ${availableCourses.length ? '' : 'disabled'}>Submit Enrollment Request</button>
      </form>
    </div>

    <div class="card">
      <div class="card-title-row">
        <h3>Registered &amp; Pending Subjects</h3>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Code</th>
              <th>Title</th>
              <th>Units</th>
              <th>Schedule &amp; Room</th>
              <th>Instructor</th>
              <th>Status</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            ${
              (res.enrollments || []).length === 0
                ? '<tr><td colspan="7" style="text-align:center; color:#64748b;">No subjects enrolled yet.</td></tr>'
                : res.enrollments
                    .map(
                      (e) => `
                  <tr>
                    <td><strong>${esc(e.code)}</strong></td>
                    <td>${esc(e.title)}</td>
                    <td>${esc(e.units)}</td>
                    <td>${esc(e.schedule)} · ${esc(e.room)}</td>
                    <td>${esc(e.instructor_name)}</td>
                    <td><span class="pill pill-${e.status.toLowerCase()}">${esc(e.status)}</span></td>
                    <td>
                      ${
                        e.status === 'Pending'
                          ? `<button class="btn btn-outline btn-sm" data-drop-id="${e.id}">Drop</button>`
                          : '<span style="color:#94a3b8; font-size:0.8rem;">Locked</span>'
                      }
                    </td>
                  </tr>
                `
                    )
                    .join('')
            }
          </tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById('quickEnrollForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const courseId = document.getElementById('selectCourseToAdd').value;
    if (!courseId) return;
    const r = await api('/api/enrollments', 'POST', { courseId: Number(courseId) });
    if (r.ok) {
      await loadMyEnrollmentPage();
      document.getElementById('enrollPageAlert').innerHTML = `<div class="alert alert-success">${esc(r.message)}</div>`;
    } else {
      document.getElementById('enrollPageAlert').innerHTML = `<div class="alert alert-error">${esc(r.message || r.error)}</div>`;
    }
  });

  main.querySelectorAll('[data-drop-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-drop-id');
      const r = await api(`/api/enrollments/${id}`, 'DELETE');
      await loadMyEnrollmentPage();
      document.getElementById('enrollPageAlert').innerHTML = `<div class="alert ${r.ok ? 'alert-success' : 'alert-error'}">${esc(r.message || r.error)}</div>`;
    });
  });
}

// 3. STUDENT: MY GRADES
async function loadMyGradesPage() {
  setHeader('My Grades', 'Official report of grades for approved subjects');
  const main = document.getElementById('portalContent');

  const res = await api('/api/my-grades');
  if (res.status === 401) return handleSessionExpired();
  if (res.status === 403) return render403(res, '#/my-grades');

  const grades = res.grades || [];
  const anyTampered = grades.some((g) => !g.integrityValid);

  main.innerHTML = `
    ${
      anyTampered
        ? `<div class="alert alert-error"><strong>Record Integrity Warning:</strong> One or more grade records failed cryptographic HMAC verification (modified outside authorized grade submission). Contact the Office of the Registrar.</div>`
        : ''
    }
    <div class="card">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Code</th>
              <th>Course Title</th>
              <th>Units</th>
              <th>Instructor</th>
              <th>Midterm</th>
              <th>Final Grade</th>
              <th>Remarks</th>
              <th>Record Integrity</th>
            </tr>
          </thead>
          <tbody>
            ${
              grades.length === 0
                ? '<tr><td colspan="8" style="text-align:center; color:#64748b;">No approved courses with grades yet.</td></tr>'
                : grades
                    .map(
                      (g) => `
                  <tr>
                    <td><strong>${esc(g.code)}</strong></td>
                    <td>${esc(g.title)}</td>
                    <td>${esc(g.units)}</td>
                    <td>${esc(g.instructor_name)}</td>
                    <td>${esc(g.midterm_grade || '—')}</td>
                    <td><strong>${esc(g.final_grade || 'In Progress')}</strong></td>
                    <td>${esc(g.remarks || '—')}</td>
                    <td>
                      <span class="pill ${g.integrityValid ? 'pill-approved' : 'pill-rejected'}">
                        ${g.integrityValid ? 'Verified' : 'TAMPERED'}
                      </span>
                    </td>
                  </tr>
                `
                    )
                    .join('')
            }
          </tbody>
        </table>
      </div>
    </div>
  `;
}

// 4. INSTRUCTOR / REGISTRAR: CLASS ROSTER
async function loadRosterPage() {
  setHeader('Class Roster', 'Enrolled student lists across university courses');
  const main = document.getElementById('portalContent');

  const res = await api('/api/roster');
  if (res.status === 401) return handleSessionExpired();
  if (res.status === 403) return render403(res, '#/roster');

  const roster = res.roster || [];
  main.innerHTML = `
    <div class="card">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Course</th>
              <th>Student ID</th>
              <th>Student Name</th>
              <th>Program / Year</th>
              <th>Enrollment Status</th>
              <th>Midterm</th>
              <th>Final</th>
              <th>Integrity</th>
            </tr>
          </thead>
          <tbody>
            ${roster
              .map(
                (r) => `
              <tr>
                <td><strong>${esc(r.course_code)}</strong></td>
                <td><code>${esc(r.id_number)}</code></td>
                <td>${esc(r.student_name)}</td>
                <td>${esc(r.department)}</td>
                <td><span class="pill pill-${r.status.toLowerCase()}">${esc(r.status)}</span></td>
                <td>${esc(r.midterm_grade || '—')}</td>
                <td>${esc(r.final_grade || '—')}</td>
                <td>
                  <span class="pill ${r.integrityValid ? 'pill-approved' : 'pill-rejected'}">
                    ${r.integrityValid ? 'Valid' : 'TAMPERED'}
                  </span>
                </td>
              </tr>
            `
              )
              .join('')}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

// 5. INSTRUCTOR: SUBMIT GRADES
async function loadSubmitGradesPage() {
  setHeader('Grade Submission', 'Encode midterm and final grades for Registrar-approved students');
  const main = document.getElementById('portalContent');

  // First check if role has grades:submit by probing roster or checking permissions
  if (!(currentUser.permissions || []).includes('grades:submit')) {
    const check = await api('/api/grades', 'POST', { enrollmentId: 0 });
    if (check.status === 403) return render403(check, '#/grades');
  }

  const res = await api('/api/roster');
  if (res.status === 401) return handleSessionExpired();
  if (res.status === 403) return render403(res, '#/grades');

  const approvedOnly = (res.roster || []).filter((r) => r.status === 'Approved');

  main.innerHTML = `
    <div id="gradeSubmitAlert"></div>
    <div class="card">
      <div class="card-title-row">
        <h3>Approved Class Sheet</h3>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Course</th>
              <th>Student</th>
              <th>Student No.</th>
              <th>Midterm Grade</th>
              <th>Final Grade</th>
              <th>Integrity</th>
              <th>Save</th>
            </tr>
          </thead>
          <tbody>
            ${
              approvedOnly.length === 0
                ? '<tr><td colspan="7" style="text-align:center;">No approved student enrollments to grade.</td></tr>'
                : approvedOnly
                    .map(
                      (r) => `
                  <tr>
                    <td><strong>${esc(r.course_code)}</strong> — ${esc(r.course_title)}</td>
                    <td>${esc(r.student_name)}</td>
                    <td><code>${esc(r.id_number)}</code></td>
                    <td><input type="text" class="grade-input" id="mid_${r.enrollment_id}" value="${esc(r.midterm_grade || '')}" placeholder="e.g. 1.75" /></td>
                    <td><input type="text" class="grade-input" id="fin_${r.enrollment_id}" value="${esc(r.final_grade || '')}" placeholder="e.g. 1.50" /></td>
                    <td>
                      <span class="pill ${r.integrityValid ? 'pill-approved' : 'pill-rejected'}">
                        ${r.integrityValid ? 'OK' : 'TAMPERED'}
                      </span>
                    </td>
                    <td>
                      <button class="btn btn-primary btn-sm" data-save-grade="${r.enrollment_id}">Save Grade</button>
                    </td>
                  </tr>
                `
                    )
                    .join('')
            }
          </tbody>
        </table>
      </div>
    </div>
  `;

  main.querySelectorAll('[data-save-grade]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const enrollmentId = Number(btn.getAttribute('data-save-grade'));
      const midtermGrade = document.getElementById(`mid_${enrollmentId}`).value;
      const finalGrade = document.getElementById(`fin_${enrollmentId}`).value;
      const r = await api('/api/grades', 'POST', { enrollmentId, midtermGrade, finalGrade });
      await loadSubmitGradesPage();
      document.getElementById('gradeSubmitAlert').innerHTML = `<div class="alert ${r.ok ? 'alert-success' : 'alert-error'}">${esc(r.message || r.error)}</div>`;
    });
  });
}

// 6. REGISTRAR: ENROLLMENT APPROVALS
async function loadApprovalsPage() {
  setHeader('Enrollment Approvals', 'Review, approve, or reject student subject registrations');
  const main = document.getElementById('portalContent');

  const res = await api('/api/registrar/enrollments');
  if (res.status === 401) return handleSessionExpired();
  if (res.status === 403) return render403(res, '#/approvals');

  main.innerHTML = `
    <div id="approvalAlert"></div>
    <div class="card">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Student</th>
              <th>ID Number</th>
              <th>Course</th>
              <th>Schedule</th>
              <th>Units</th>
              <th>Status</th>
              <th>Registrar Action</th>
            </tr>
          </thead>
          <tbody>
            ${(res.enrollments || [])
              .map(
                (e) => `
              <tr>
                <td><strong>${esc(e.student_name)}</strong><div style="font-size:0.76rem; color:#64748b;">${esc(e.department)}</div></td>
                <td><code>${esc(e.id_number)}</code></td>
                <td><strong>${esc(e.course_code)}</strong> — ${esc(e.course_title)}</td>
                <td>${esc(e.schedule)}</td>
                <td>${esc(e.units)}</td>
                <td><span class="pill pill-${e.status.toLowerCase()}">${esc(e.status)}</span></td>
                <td>
                  <div style="display:flex; gap:0.35rem;">
                    <button class="btn btn-success btn-sm" data-approve-id="${e.id}" ${e.status === 'Approved' ? 'disabled' : ''}>Approve</button>
                    <button class="btn btn-danger btn-sm" data-reject-id="${e.id}" ${e.status === 'Rejected' ? 'disabled' : ''}>Reject</button>
                  </div>
                </td>
              </tr>
            `
              )
              .join('')}
          </tbody>
        </table>
      </div>
    </div>
  `;

  main.querySelectorAll('[data-approve-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const enrollmentId = Number(btn.getAttribute('data-approve-id'));
      const r = await api('/api/registrar/enrollments', 'POST', { enrollmentId, decision: 'Approved' });
      await loadApprovalsPage();
      document.getElementById('approvalAlert').innerHTML = `<div class="alert ${r.ok ? 'alert-success' : 'alert-error'}">${esc(r.message || r.error)}</div>`;
    });
  });

  main.querySelectorAll('[data-reject-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const enrollmentId = Number(btn.getAttribute('data-reject-id'));
      const r = await api('/api/registrar/enrollments', 'POST', { enrollmentId, decision: 'Rejected' });
      await loadApprovalsPage();
      document.getElementById('approvalAlert').innerHTML = `<div class="alert ${r.ok ? 'alert-warn' : 'alert-error'}">${esc(r.message || r.error)}</div>`;
    });
  });
}

// 7. REGISTRAR: STUDENT MASTER RECORDS (Decrypted At-Rest PII + Transcripts)
async function loadMasterRecordsPage() {
  setHeader('Student Master Records', 'Official academic transcripts and authorized financial/aid records');
  const main = document.getElementById('portalContent');

  const res = await api('/api/registrar/records');
  if (res.status === 401) return handleSessionExpired();
  if (res.status === 403) return render403(res, '#/records');

  main.innerHTML = (res.records || [])
    .map(
      (s) => `
      <div class="card">
        <div class="card-title-row">
          <div>
            <h3>${esc(s.full_name)} (<code>${esc(s.id_number)}</code>)</h3>
            <div style="font-size:0.83rem; color:#64748b;">${esc(s.department)} · ${esc(s.email)}</div>
          </div>
          <div style="font-size:0.8rem; background:#f8fafc; border:1px solid #e2e8f0; padding:0.4rem 0.7rem; border-radius:7px;">
            <strong>Confidential Record (Decrypted from AES-256-GCM):</strong><br/>
            <code>${esc(s.decryptedFinancialRecord)}</code>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Course</th>
                <th>Units</th>
                <th>Status</th>
                <th>Midterm</th>
                <th>Final</th>
                <th>Remarks</th>
                <th>HMAC Seal</th>
              </tr>
            </thead>
            <tbody>
              ${
                s.subjects.length === 0
                  ? '<tr><td colspan="7">No subjects on record.</td></tr>'
                  : s.subjects
                      .map(
                        (sub) => `
                    <tr>
                      <td><strong>${esc(sub.code)}</strong> — ${esc(sub.title)}</td>
                      <td>${esc(sub.units)}</td>
                      <td><span class="pill pill-${sub.status.toLowerCase()}">${esc(sub.status)}</span></td>
                      <td>${esc(sub.midterm_grade || '—')}</td>
                      <td><strong>${esc(sub.final_grade || '—')}</strong></td>
                      <td>${esc(sub.remarks || '—')}</td>
                      <td>
                        <span class="pill ${sub.integrityValid ? 'pill-approved' : 'pill-rejected'}">
                          ${sub.integrityValid ? 'Verified' : 'TAMPERED!'}
                        </span>
                      </td>
                    </tr>
                  `
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </div>
    `
    )
    .join('');
}

// 8. ADMIN: USER ACCOUNTS & ENCRYPTED STORAGE VIEW
async function loadAdminUsersPage() {
  setHeader('User Accounts', 'Manage portal users, role assignments, and verify encrypted storage');
  const main = document.getElementById('portalContent');

  const res = await api('/api/admin/users');
  if (res.status === 401) return handleSessionExpired();
  if (res.status === 403) return render403(res, '#/admin/users');

  main.innerHTML = `
    <div id="adminUsersAlert"></div>

    <div class="card">
      <div class="card-title-row"><h3>Create Portal Account</h3></div>
      <form id="createUserForm" class="inline-form-grid">
        <div class="field">
          <label>Username</label>
          <input type="text" id="newUsername" placeholder="e.g. mark_s" required />
        </div>
        <div class="field">
          <label>Full Name</label>
          <input type="text" id="newFullName" placeholder="Mark Santos" required />
        </div>
        <div class="field">
          <label>Role</label>
          <select id="newRole">
            <option value="Student">Student</option>
            <option value="Instructor">Instructor</option>
            <option value="Registrar">Registrar</option>
            <option value="Admin">Admin</option>
          </select>
        </div>
        <div class="field">
          <label>Department / Year</label>
          <input type="text" id="newDept" placeholder="BSCS 1st Yr" />
        </div>
        <div class="field">
          <label>Initial Password</label>
          <input type="text" id="newPassword" placeholder="TempPass123" required />
        </div>
        <button type="submit" class="btn btn-primary">Create User</button>
      </form>
    </div>

    <div class="card">
      <div class="card-title-row">
        <h3>Directory &amp; At-Rest Database Storage</h3>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Username &amp; Name</th>
              <th>Role</th>
              <th>Password Hash (<code>scrypt</code> at rest)</th>
              <th>Encrypted Record (<code>AES-256-GCM</code> at rest)</th>
              <th>Status</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            ${(res.users || [])
              .map(
                (u) => `
              <tr>
                <td><strong>${esc(u.username)}</strong><div style="font-size:0.78rem; color:#64748b;">${esc(u.full_name)}</div></td>
                <td>
                  <select data-role-user="${u.id}" style="padding:0.25rem 0.4rem; font-size:0.8rem;">
                    ${['Student', 'Instructor', 'Registrar', 'Admin']
                      .map((r) => `<option value="${r}" ${u.role === r ? 'selected' : ''}>${r}</option>`)
                      .join('')}
                  </select>
                </td>
                <td><code title="${esc(u.password_hash)}">${esc(u.password_hash.slice(0, 26))}…</code></td>
                <td><code title="${esc(u.encrypted_ssn_or_aid)}">${esc(u.encrypted_ssn_or_aid.slice(0, 26))}…</code></td>
                <td><span class="pill ${u.is_active ? 'pill-approved' : 'pill-rejected'}">${u.is_active ? 'Active' : 'Locked'}</span></td>
                <td>
                  <button class="btn btn-outline btn-sm" data-lock-user="${u.id}">
                    ${u.is_active ? 'Lock' : 'Unlock'}
                  </button>
                </td>
              </tr>
            `
              )
              .join('')}
          </tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById('createUserForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const r = await api('/api/admin/users', 'POST', {
      username: document.getElementById('newUsername').value,
      fullName: document.getElementById('newFullName').value,
      role: document.getElementById('newRole').value,
      department: document.getElementById('newDept').value,
      password: document.getElementById('newPassword').value
    });
    await loadAdminUsersPage();
    document.getElementById('adminUsersAlert').innerHTML = `<div class="alert ${r.ok ? 'alert-success' : 'alert-error'}">${esc(r.message || r.error)}</div>`;
  });

  main.querySelectorAll('[data-lock-user]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const userId = Number(btn.getAttribute('data-lock-user'));
      const r = await api('/api/admin/users', 'POST', { action: 'toggleActive', userId });
      await loadAdminUsersPage();
      document.getElementById('adminUsersAlert').innerHTML = `<div class="alert ${r.ok ? 'alert-success' : 'alert-error'}">${esc(r.message || r.error)}</div>`;
    });
  });

  main.querySelectorAll('[data-role-user]').forEach((sel) => {
    sel.addEventListener('change', async () => {
      const userId = Number(sel.getAttribute('data-role-user'));
      const r = await api('/api/admin/users', 'POST', { action: 'changeRole', userId, role: sel.value });
      await refreshCurrentUser();
      await loadAdminUsersPage();
      document.getElementById('adminUsersAlert').innerHTML = `<div class="alert ${r.ok ? 'alert-success' : 'alert-error'}">${esc(r.message || r.error)}</div>`;
    });
  });
}

// 9. ADMIN: ROLE & PERMISSION MATRIX
async function loadAdminPermissionsPage() {
  setHeader('Role & Permission Matrix', 'Access control policy enforced across Student, Instructor, Registrar, and Admin roles');
  const main = document.getElementById('portalContent');

  const res = await api('/api/admin/permissions');
  if (res.status === 401) return handleSessionExpired();
  if (res.status === 403) return render403(res, '#/admin/permissions');

  const roles = ['Student', 'Instructor', 'Registrar', 'Admin'];
  main.innerHTML = `
    <div id="matrixAlert"></div>
    <div class="card">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Module</th>
              <th>Action / Permission</th>
              <th>Protected Endpoint</th>
              <th style="text-align:center;">Student</th>
              <th style="text-align:center;">Instructor</th>
              <th style="text-align:center;">Registrar</th>
              <th style="text-align:center;">Admin</th>
            </tr>
          </thead>
          <tbody>
            ${(res.matrix || [])
              .map(
                (row) => `
              <tr>
                <td><strong>${esc(row.module_name)}</strong></td>
                <td>${esc(row.action_label)}<div style="font-size:0.75rem; color:#64748b;"><code>${esc(row.permission_key)}</code></div></td>
                <td><code>${esc(row.endpoint_pattern)}</code></td>
                ${roles
                  .map(
                    (r) => `
                  <td class="matrix-cell">
                    <button class="matrix-btn ${row[r] ? 'on' : 'off'}" data-perm-key="${esc(row.permission_key)}" data-perm-role="${r}">
                      ${row[r] ? '✓ Allowed' : '— Denied'}
                    </button>
                  </td>
                `
                  )
                  .join('')}
              </tr>
            `
              )
              .join('')}
          </tbody>
        </table>
      </div>
    </div>
  `;

  main.querySelectorAll('[data-perm-key]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const permissionKey = btn.getAttribute('data-perm-key');
      const role = btn.getAttribute('data-perm-role');
      const r = await api('/api/admin/permissions', 'POST', { permissionKey, role });
      await refreshCurrentUser();
      await loadAdminPermissionsPage();
      if (!r.ok) {
        document.getElementById('matrixAlert').innerHTML = `<div class="alert alert-error">${esc(r.error)}</div>`;
      }
    });
  });
}

// 10. ADMIN: SECURITY AUDIT LOGS
async function loadAdminAuditLogsPage() {
  setHeader('Security Audit Logs', 'Chronological trail of logins, access denials (401/403), SQLi alerts, and record updates');
  const main = document.getElementById('portalContent');

  const res = await api('/api/admin/audit-logs');
  if (res.status === 401) return handleSessionExpired();
  if (res.status === 403) return render403(res, '#/admin/audit-logs');

  main.innerHTML = `
    <div class="card">
      <div class="card-title-row">
        <h3>System Event Trail (Latest 100 Entries)</h3>
        <button id="btnRefreshLogs" class="btn btn-outline btn-sm">Refresh Logs</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Actor</th>
              <th>Role</th>
              <th>Action</th>
              <th>Resource</th>
              <th>Status</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            ${(res.logs || [])
              .map((l) => {
                let cls = 'pill-approved';
                if (/ALERT|SQLI|ERR|INTEGRITY/i.test(l.status + l.action)) cls = 'pill-rejected';
                else if (/401|403|429|FAIL|BLOCKED/i.test(l.status)) cls = 'pill-pending';
                return `
                  <tr>
                    <td style="white-space:nowrap; font-size:0.78rem;"><code>${esc(l.timestamp.replace('T', ' ').slice(0, 19))}</code></td>
                    <td><strong>${esc(l.username)}</strong></td>
                    <td>${esc(l.role)}</td>
                    <td><code>${esc(l.action)}</code></td>
                    <td><code>${esc(l.resource)}</code></td>
                    <td><span class="pill ${cls}">${esc(l.status)}</span></td>
                    <td style="font-size:0.81rem;">${esc(l.details)}</td>
                  </tr>
                `;
              })
              .join('')}
          </tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById('btnRefreshLogs').addEventListener('click', loadAdminAuditLogsPage);
}

// 11. MY PROFILE
async function loadProfilePage() {
  setHeader('My Account Profile', 'Authenticated session details and personal encrypted record');
  const main = document.getElementById('portalContent');
  await refreshCurrentUser();

  main.innerHTML = `
    <div class="card">
      <h3>Account Information</h3>
      <div style="display:grid; gap:0.55rem; margin-top:0.85rem; font-size:0.9rem;">
        <div><strong>Full Name:</strong> ${esc(currentUser.fullName)}</div>
        <div><strong>Username:</strong> <code>${esc(currentUser.username)}</code></div>
        <div><strong>ID Number:</strong> <code>${esc(currentUser.idNumber)}</code></div>
        <div><strong>Assigned Role:</strong> <span class="pill pill-approved">${esc(currentUser.role)}</span></div>
        <div><strong>Department:</strong> ${esc(currentUser.department)}</div>
        <div><strong>Email:</strong> ${esc(currentUser.email)}</div>
        <div><strong>Confidential Record (Decrypted from AES-256-GCM at-rest storage):</strong> <code>${esc(currentUser.decryptedRecord || '—')}</code></div>
        <div><strong>Granted Permissions:</strong> ${(currentUser.permissions || []).map((p) => `<code>${esc(p)}</code>`).join(' ')}</div>
      </div>
    </div>
  `;
}

// ============================================================================
// AUTHENTICATION & BOOTSTRAP
// ============================================================================

async function refreshCurrentUser() {
  if (!token) return false;
  const res = await api('/api/auth/me');
  if (!res.ok || !res.authenticated) {
    token = null;
    localStorage.removeItem('gu_portal_token');
    return false;
  }
  currentUser = res.user;
  if (res.config) {
    testConfig = res.config;
    syncTestBarUI();
  }
  return true;
}

function handleSessionExpired() {
  token = null;
  localStorage.removeItem('gu_portal_token');
  showLoginScreen('Your session has expired. Please sign in again.');
}

document.addEventListener('DOMContentLoaded', async () => {
  // Load initial test harness config
  const cfg = await api('/api/test-config');
  if (cfg.ok) {
    testConfig = { sqlMode: cfg.sqlMode, rateLimitEnabled: cfg.rateLimitEnabled };
    syncTestBarUI();
  }

  // Show/hide password toggle
  document.getElementById('chkShowPassword').addEventListener('change', (e) => {
    document.getElementById('loginPassword').type = e.target.checked ? 'text' : 'password';
  });

  // Login Form Submit
  document.getElementById('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = document.getElementById('loginUsername').value;
    const password = document.getElementById('loginPassword').value;

    const res = await api('/api/auth/login', 'POST', { username, password });
    if (res.ok && res.token) {
      token = res.token;
      localStorage.setItem('gu_portal_token', token);
      await refreshCurrentUser();
      document.getElementById('loginPassword').value = '';
      showPortalShell();
      window.location.hash = getDefaultRouteForRole(currentUser.role);
      await routeToCurrentHash();
    } else {
      showLoginScreen(res.message || res.error || 'Sign in failed.');
    }
  });

  // Logout
  document.getElementById('btnLogout').addEventListener('click', async () => {
    await api('/api/auth/logout', 'POST');
    token = null;
    localStorage.removeItem('gu_portal_token');
    window.location.hash = '';
    showLoginScreen();
  });

  // Hash router listener (allows manually typing #/admin/users etc. in browser bar!)
  window.addEventListener('hashchange', () => {
    if (currentUser) routeToCurrentHash();
  });

  // Subtle Floating Test Bar Controls
  document.getElementById('btnSqlVuln').addEventListener('click', async () => {
    const r = await api('/api/test-config', 'POST', { sqlMode: 'vulnerable' });
    testConfig.sqlMode = r.sqlMode;
    syncTestBarUI();
    const searchEl = document.getElementById('catalogSearchInput');
    if (searchEl && searchEl.value.trim()) loadCatalogPage(searchEl.value);
  });

  document.getElementById('btnSqlParam').addEventListener('click', async () => {
    const r = await api('/api/test-config', 'POST', { sqlMode: 'parameterized' });
    testConfig.sqlMode = r.sqlMode;
    syncTestBarUI();
    const searchEl = document.getElementById('catalogSearchInput');
    if (searchEl && searchEl.value.trim()) loadCatalogPage(searchEl.value);
  });

  document.getElementById('btnToggleMoreTools').addEventListener('click', () => {
    document.getElementById('testBarDrawer').classList.toggle('hidden');
  });

  document.getElementById('chkRateLimit').addEventListener('change', async (e) => {
    const r = await api('/api/test-config', 'POST', { rateLimitEnabled: e.target.checked });
    testConfig.rateLimitEnabled = r.rateLimitEnabled;
    syncTestBarUI();
  });

  document.getElementById('btnTamperDb').addEventListener('click', async () => {
    await api('/api/test-tamper-grade', 'POST', { restore: false });
    if (currentUser) routeToCurrentHash();
  });

  document.getElementById('btnRestoreDbGrade').addEventListener('click', async () => {
    await api('/api/test-tamper-grade', 'POST', { restore: true });
    if (currentUser) routeToCurrentHash();
  });

  document.getElementById('btnResetDb').addEventListener('click', async () => {
    await api('/api/test-reset', 'POST');
    token = null;
    localStorage.removeItem('gu_portal_token');
    window.location.hash = '';
    showLoginScreen('System database reset to clean initial test state.');
  });

  // Check existing session on page load
  const restored = await refreshCurrentUser();
  if (restored) {
    showPortalShell();
    await routeToCurrentHash();
  } else {
    showLoginScreen();
  }
});
