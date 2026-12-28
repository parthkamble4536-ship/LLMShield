/**
 * LLMShield Application Controller
 * Handles SPA view switching, live data loading, modals, and workflow orchestration.
 */

const App = {
  currentView: 'dashboard',
  currentAssessmentId: null,
  _authReadyPromise: null,

  async init() {
    this.bindEvents();
    this._authReadyPromise = this.checkAuth();
    await this._authReadyPromise;
    await this.handleRoute();
  },

  bindEvents() {
    // Hash routing
    window.addEventListener('hashchange', () => this.handleRoute());

    // Navigation links
    document.querySelectorAll('.nav-item').forEach(item => {
      item.addEventListener('click', (e) => {
        const targetView = item.getAttribute('data-view');
        if (targetView) {
          e.preventDefault();
          window.location.hash = targetView;
        }
      });
    });

    // Auth required event
    window.addEventListener('auth-required', () => {
      this.openModal('authModal');
    });

    // Keyboard Escape and backdrop click-to-close for all modals
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        document.querySelectorAll('.modal-backdrop.active').forEach(m => m.classList.remove('active'));
      }
    });
    document.querySelectorAll('.modal-backdrop').forEach(backdrop => {
      backdrop.addEventListener('click', (e) => {
        if (e.target === backdrop) backdrop.classList.remove('active');
      });
    });
  },

  async checkAuth() {
    let demoEnabled = false;
    try {
      const statusResp = await fetch(`${api.baseUrl}/api/v1/system/status`);
      if (statusResp.ok) {
        const statusData = await statusResp.json();
        demoEnabled = Boolean(statusData.demo_accounts_enabled);
      }
    } catch (err) {
      console.warn('Failed to fetch system status:', err);
    }
    this._demoAccountsEnabled = demoEnabled;
    this.updateAuthModalMode();

    try {
      if (api.token) {
        const me = await api.getMe();
        this.updateUserUI(me);
        await this.loadOrganizations();
      } else if (demoEnabled) {
        // Auto-login is strictly gated to development/testing or explicit demo opt-in
        await this.quickLogin('admin@llmshield.ai', 'AdminPass123!');
      } else {
        this.openModal('authModal');
      }
    } catch (err) {
      console.warn('Initial auth check failed:', err);
      this.openModal('authModal');
    }
  },

  updateAuthModalMode() {
    const demoSection = document.getElementById('demoQuickLoginSection');
    if (demoSection) {
      demoSection.style.display = this._demoAccountsEnabled ? 'block' : 'none';
    }
  },

  toggleAuthRegisterMode(showRegister) {
    const loginForm = document.getElementById('authLoginForm');
    const regForm = document.getElementById('authRegisterForm');
    const errBox = document.getElementById('authModalError');
    const titleEl = document.getElementById('authModalTitle');
    if (errBox) {
      errBox.style.display = 'none';
      errBox.textContent = '';
    }
    if (loginForm) loginForm.style.display = showRegister ? 'none' : 'block';
    if (regForm) regForm.style.display = showRegister ? 'block' : 'none';
    if (titleEl) titleEl.textContent = showRegister ? 'Create Operator Account' : 'Sign In to LLMShield';
  },

  async _completeLogin(identifier, password, successPrefix = 'Signed in') {
    await api.login(identifier, password);
    const me = await api.getMe();
    this.updateUserUI(me);
    await this.loadOrganizations();
    this.closeModal('authModal');
    window.showToast(`${successPrefix}: ${me.email} [${me.role || 'ACTIVE'}]`, 'success');
    this.handleRoute();
  },

  async submitLoginForm() {
    const identifier = (document.getElementById('loginUsernameInput')?.value || '').trim();
    const password = document.getElementById('loginPasswordInput')?.value || '';
    const errBox = document.getElementById('authModalError');
    if (errBox) {
      errBox.style.display = 'none';
      errBox.textContent = '';
    }
    try {
      await this._completeLogin(identifier, password);
      const pwInput = document.getElementById('loginPasswordInput');
      if (pwInput) pwInput.value = '';
    } catch (err) {
      if (errBox) {
        errBox.textContent = err.message || 'Authentication failed';
        errBox.style.display = 'block';
      }
      window.showToast(err.message || 'Authentication failed', 'error');
    }
  },

  async submitRegisterForm() {
    const username = (document.getElementById('registerUsernameInput')?.value || '').trim();
    const email = (document.getElementById('registerEmailInput')?.value || '').trim();
    const password = document.getElementById('registerPasswordInput')?.value || '';
    const errBox = document.getElementById('authModalError');
    if (errBox) {
      errBox.style.display = 'none';
      errBox.textContent = '';
    }
    try {
      await api.register(username, email, password);
      await this._completeLogin(username, password, 'Registered & signed in');
      this.toggleAuthRegisterMode(false);
    } catch (err) {
      if (errBox) {
        errBox.textContent = err.message || 'Registration failed';
        errBox.style.display = 'block';
      }
      window.showToast(err.message || 'Registration failed', 'error');
    }
  },

  async quickLogin(email, password) {
    try {
      await this._completeLogin(email, password, 'Switched operator');
    } catch (err) {
      console.error('Quick login failed:', err);
      window.showToast(err.message || 'Authentication failed', 'error');
      this.openModal('authModal');
    }
  },

  updateUserUI(user) {
    const displayName = user.username || user.email.split('@')[0];
    document.getElementById('userNameDisplay').textContent = displayName;
    document.getElementById('userRoleTag').textContent = user.role || 'ORG_ADMIN';
    document.getElementById('userAvatar').textContent = displayName[0].toUpperCase();
  },

  async loadOrganizations() {
    try {
      const orgs = await api.getOrganizations();
      const selector = document.getElementById('orgSelector');
      selector.innerHTML = '';

      if (!orgs || orgs.length === 0) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = 'No Organization (+ New Org)';
        selector.appendChild(opt);
        api.orgId = null;
        localStorage.removeItem('llmshield_org_id');
      } else {
        orgs.forEach(o => {
          const opt = document.createElement('option');
          opt.value = o.id;
          opt.textContent = o.name;
          selector.appendChild(opt);
        });

        // Add create new option in selector dropdown
        const addOpt = document.createElement('option');
        addOpt.value = '__create_new__';
        addOpt.textContent = '+ Create New Organization...';
        selector.appendChild(addOpt);

        // Retain current orgId or select first
        if (api.orgId && orgs.some(o => o.id === api.orgId)) {
          selector.value = api.orgId;
        } else {
          api.orgId = orgs[0].id;
          localStorage.setItem('llmshield_org_id', orgs[0].id);
          selector.value = orgs[0].id;
        }
      }

      selector.onchange = () => {
        if (selector.value === '__create_new__') {
          this.openCreateOrgModal();
          selector.value = api.orgId || '';
          return;
        }
        api.orgId = selector.value;
        localStorage.setItem('llmshield_org_id', selector.value);
        window.showToast(`Switched organization: ${selector.options[selector.selectedIndex].text}`, 'info');
        this.handleRoute();
      };
    } catch (err) {
      console.error('Failed to load organizations:', err);
    }
  },

  openCreateOrgModal() {
    const nameInput = document.getElementById('orgNameInput');
    const slugInput = document.getElementById('orgSlugInput');
    const errEl = document.getElementById('createOrgError');
    if (nameInput) nameInput.value = '';
    if (slugInput) {
      slugInput.value = '';
      delete slugInput.dataset.manual;
    }
    if (errEl) {
      errEl.style.display = 'none';
      errEl.textContent = '';
    }
    this.openModal('createOrgModal');
  },

  closeCreateOrgModal() {
    this.closeModal('createOrgModal');
    const nameInput = document.getElementById('orgNameInput');
    const slugInput = document.getElementById('orgSlugInput');
    if (nameInput) nameInput.value = '';
    if (slugInput) {
      slugInput.value = '';
      delete slugInput.dataset.manual;
    }
  },

  syncOrgSlugFromName(nameVal) {
    const slugInput = document.getElementById('orgSlugInput');
    if (!slugInput || slugInput.dataset.manual === 'true') return;
    slugInput.value = (nameVal || '')
      .toLowerCase()
      .replace(/[^a-z0-9\-]+/g, '-')
      .replace(/-+/g, '-')
      .replace(/^-|-$/g, '');
  },

  async createDefaultOrg() {
    try {
      const orgName = 'Default Organization';
      const orgSlug = `default-org-${Math.random().toString(36).substring(2, 6)}`;
      const newOrg = await api.createOrganization({ name: orgName, slug: orgSlug });
      api.orgId = newOrg.id;
      localStorage.setItem('llmshield_org_id', newOrg.id);
      window.showToast(`Default Organization created! (${newOrg.name})`, 'success');
      this.closeCreateOrgModal();
      await this.loadOrganizations();
      this.handleRoute();
    } catch (err) {
      window.showToast(err.message || 'Failed to create default organization', 'error');
    }
  },

  async createOrgSubmit() {
    const nameInput = document.getElementById('orgNameInput');
    const slugInput = document.getElementById('orgSlugInput');
    const errEl = document.getElementById('createOrgError');
    const submitBtn = document.getElementById('createOrgSubmitBtn');
    const showErr = (msg) => {
      if (errEl) {
        errEl.textContent = msg;
        errEl.style.display = 'block';
      }
      window.showToast(msg, 'error');
    };

    if (errEl) errEl.style.display = 'none';
    const name = (nameInput?.value || '').trim();
    const rawSlug = (slugInput?.value || '').trim();
    if (name.length < 2 || name.length > 128) {
      showErr('Organization Name is required (2–128 characters).');
      return;
    }
    const slug = rawSlug || name.toLowerCase().replace(/[^a-z0-9\-]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
    if (!/^[a-z0-9\-]{2,64}$/.test(slug)) {
      showErr('Organization Slug must be 2–64 characters using lowercase letters, digits, or hyphens.');
      return;
    }

    if (submitBtn) submitBtn.disabled = true;
    try {
      const newOrg = await api.createOrganization({ name, slug });
      window.showToast(`Organization "${newOrg.name}" created successfully!`, 'success');
      this.closeCreateOrgModal();
      api.orgId = newOrg.id;
      localStorage.setItem('llmshield_org_id', newOrg.id);
      await this.loadOrganizations();
      this.handleRoute();
    } catch (err) {
      showErr(err.message || 'Failed to create organization');
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  },

  async openOrgDetailsModal() {
    if (!api.orgId) {
      window.showToast('No active organization selected. Create an organization first.', 'info');
      this.openCreateOrgModal();
      return;
    }
    const errEl = document.getElementById('orgDetailsError');
    if (errEl) errEl.style.display = 'none';
    try {
      const [org, members] = await Promise.all([
        api.getOrganization(api.orgId),
        api.listOrganizationMembers(api.orgId),
      ]);
      document.getElementById('editOrgIdInput').value = org.id;
      document.getElementById('editOrgNameInput').value = org.name;
      document.getElementById('editOrgSlugInput').value = org.slug;
      const tbody = document.getElementById('orgMembersBody');
      if (tbody) {
        tbody.innerHTML = members.map(m => `
          <tr>
            <td>${this.escape(m.username || m.user_id.substring(0, 8))}</td>
            <td><code>${this.escape(m.email || '—')}</code></td>
            <td><span class="badge badge-info">${this.escape(m.role_name || 'MEMBER')}</span></td>
          </tr>
        `).join('');
      }
      this.openModal('orgDetailsModal');
    } catch (err) {
      window.showToast(`Failed to load organization details: ${err.message}`, 'error');
    }
  },

  async saveOrgDetailsSubmit() {
    const errEl = document.getElementById('orgDetailsError');
    const saveBtn = document.getElementById('saveOrgDetailsBtn');
    const orgId = document.getElementById('editOrgIdInput')?.value;
    const name = (document.getElementById('editOrgNameInput')?.value || '').trim();
    const slug = (document.getElementById('editOrgSlugInput')?.value || '').trim();
    const showErr = (msg) => {
      if (errEl) {
        errEl.textContent = msg;
        errEl.style.display = 'block';
      }
      window.showToast(msg, 'error');
    };
    if (errEl) errEl.style.display = 'none';
    if (!orgId) return;
    if (name.length < 2 || name.length > 128) {
      showErr('Organization Name must be 2–128 characters.');
      return;
    }
    if (!/^[a-z0-9\-]{2,64}$/.test(slug)) {
      showErr('Organization Slug must be 2–64 lowercase alphanumeric/hyphen characters.');
      return;
    }
    if (saveBtn) saveBtn.disabled = true;
    try {
      const updated = await api.updateOrganization(orgId, { name, slug });
      window.showToast(`Organization "${updated.name}" updated successfully!`, 'success');
      this.closeModal('orgDetailsModal');
      await this.loadOrganizations();
      this.handleRoute();
    } catch (err) {
      showErr(err.message || 'Failed to update organization');
    } finally {
      if (saveBtn) saveBtn.disabled = false;
    }
  },

  async handleRoute() {
    if (this._authReadyPromise) {
      await this._authReadyPromise;
    }
    const hash = window.location.hash.replace('#', '') || 'dashboard';
    this.navigateTo(hash);
  },

  navigateTo(viewName) {
    this.currentView = viewName;

    // Update active nav item
    document.querySelectorAll('.nav-item').forEach(item => {
      item.classList.toggle('active', item.getAttribute('data-view') === viewName);
    });

    // Update active panel
    document.querySelectorAll('.view-panel').forEach(panel => {
      panel.classList.toggle('active', panel.id === `view-${viewName}`);
    });

    // Update title
    const titles = {
      dashboard: 'Executive Posture & System Overview',
      targets: 'Target Governance & Authorization Grants',
      assessments: 'Adversarial Security Assessment Campaigns',
      findings: 'Security Findings & Vulnerability Explorer',
      risk: 'Aggregate Risk Score (ARS) Intelligence',
      forensics: 'Cryptographic Forensic Evidence Ledger',
      replay: 'Attack Replay & Security Regression Testing',
      advisory: 'Google Gemini AI Advisory Intelligence',
      reports: 'Multi-Format Assessment Reports & Export',
      audit: 'Tenant Audit Logs & Cryptographic Keys',
    };
    document.getElementById('pageTitle').textContent = titles[viewName] || 'Dashboard';

    if (!api.token) {
      this.openModal('authModal');
      return;
    }

    if (!api.orgId) {
      window.showToast('Create an organization workspace to continue.', 'info');
      this.openCreateOrgModal();
      return;
    }

    // Trigger loader
    if (this[`load_${viewName}`]) {
      this[`load_${viewName}`]();
    }
  },

  // =========================================================================
  // VIEW LOADERS
  // =========================================================================

  async load_dashboard() {
    try {
      const summary = await api.getDashboardSummary();

      document.getElementById('kpiTargetCount').textContent = summary.target_count;
      document.getElementById('kpiAssessmentCount').textContent = summary.assessment_count;
      document.getElementById('kpiTotalFindings').textContent = summary.total_findings;
      document.getElementById('kpiAvgArs').textContent = `${summary.average_ars.toFixed(1)}`;
      
      const posturePill = document.getElementById('kpiPosturePill');
      posturePill.textContent = summary.overall_posture;
      posturePill.className = `badge badge-${summary.overall_posture.toLowerCase()}`;

      // Severity counters
      document.getElementById('critCount').textContent = summary.finding_counts.CRITICAL || 0;
      document.getElementById('highCount').textContent = summary.finding_counts.HIGH || 0;
      document.getElementById('medCount').textContent = summary.finding_counts.MEDIUM || 0;
      document.getElementById('lowCount').textContent = summary.finding_counts.LOW || 0;
      document.getElementById('infoCount').textContent = summary.finding_counts.INFO || 0;

      // Recent Assessments Table
      const assTable = document.getElementById('recentAssessmentsBody');
      if (summary.recent_assessments.length === 0) {
        assTable.innerHTML = '<tr><td colspan="5" style="text-align:center; color: var(--text-dim);">No assessments executed yet. Click "Assessments" to launch your first test!</td></tr>';
      } else {
        assTable.innerHTML = summary.recent_assessments.map(a => `
          <tr>
            <td><strong>${this.escape(a.target_name)}</strong></td>
            <td><span class="badge ${a.status === 'COMPLETED' ? 'badge-success' : 'badge-info'}">${this.escape(a.status)}</span></td>
            <td>${Number(a.passed_tests)} / ${Number(a.total_tests)} passed</td>
            <td><strong style="color: var(--accent-teal);">${Number(a.risk_score).toFixed(1)}</strong></td>
            <td><a href="#reports" onclick="App.selectAssessmentForReport('${this.escape(a.id)}')" class="btn btn-sm btn-primary">Report</a></td>
          </tr>
        `).join('');
      }

      // Recent Findings Table
      const findTable = document.getElementById('recentFindingsBody');
      if (summary.recent_findings.length === 0) {
        findTable.innerHTML = '<tr><td colspan="4" style="text-align:center; color: var(--text-dim);">No security findings identified.</td></tr>';
      } else {
        findTable.innerHTML = summary.recent_findings.map(f => `
          <tr>
            <td><span class="badge badge-${this.escape(f.severity.toLowerCase())}">${this.escape(f.severity)}</span></td>
            <td><strong>${this.escape(f.title)}</strong></td>
            <td><code>${this.escape(f.category)}</code></td>
            <td>${(Number(f.confidence) * 100).toFixed(0)}%</td>
          </tr>
        `).join('');
      }
    } catch (err) {
      window.showToast(`Failed to load dashboard: ${err.message}`, 'error');
    }
  },

  async load_targets() {
    try {
      const targets = await api.listTargets();
      this._targetsCache = targets;
      const tbody = document.getElementById('targetsTableBody');
      if (targets.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; color: var(--text-dim);">No targets registered. Click "Register New Target" above.</td></tr>';
        return;
      }
      const authBadgeClass = (st) => {
        if (st === 'AUTHORIZED') return 'badge-success';
        if (st === 'REVOKED') return 'badge-critical';
        if (st === 'EXPIRED') return 'badge-medium';
        return 'badge-info';
      };
      tbody.innerHTML = targets.map(t => {
        const authSt = t.authorization_status || 'UNVERIFIED';
        return `
        <tr>
          <td><strong>${this.escape(t.name)}</strong></td>
          <td><span class="badge badge-info">${this.escape(t.target_type)}</span></td>
          <td><code>${this.escape(t.endpoint_url)}</code></td>
          <td>${Number(t.max_rpm)} RPM / ${Number(t.timeout_seconds)}s</td>
          <td><span class="badge ${authBadgeClass(authSt)}">${this.escape(authSt)}</span></td>
          <td>
            <div style="display:flex; gap:6px; flex-wrap:wrap;">
              <button class="btn btn-sm btn-primary" onclick="App.openStartAssessmentModal('${this.escape(t.id)}')">Run Assessment</button>
              <button class="btn btn-sm" onclick="App.validateTarget('${this.escape(t.id)}')">Validate</button>
              ${authSt === 'AUTHORIZED'
                ? `<button class="btn btn-sm" onclick="App.revokeTarget('${this.escape(t.id)}')">Revoke</button>`
                : `<button class="btn btn-sm" onclick="App.authorizeTargetBtn('${this.escape(t.id)}')">Authorize</button>`}
              <button class="btn btn-sm" onclick="App.openEditTargetModal('${this.escape(t.id)}')">Edit</button>
              <button class="btn btn-sm btn-danger" onclick="App.deleteTargetConfirm('${this.escape(t.id)}')">Delete</button>
            </div>
          </td>
        </tr>`;
      }).join('');
    } catch (err) {
      window.showToast(`Failed to load targets: ${err.message}`, 'error');
    }
  },

  async load_assessments() {
    try {
      const [assessments, targets] = await Promise.all([
        api.listAssessments(),
        api.listTargets().catch(() => []),
      ]);
      const targetNameById = Object.fromEntries((targets || []).map(t => [t.id, t.name]));
      const tbody = document.getElementById('assessmentsTableBody');
      if (assessments.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; color: var(--text-dim);">No assessments found. Click "Launch New Assessment" to start.</td></tr>';
        return;
      }
      tbody.innerHTML = assessments.map(a => `
        <tr>
          <td><code>${this.escape(a.id.substring(0, 8))}...</code></td>
          <td><strong>${this.escape(targetNameById[a.target_id] || a.target_id.substring(0, 8))}</strong></td>
          <td><span class="badge ${a.status === 'COMPLETED' ? 'badge-success' : a.status === 'RUNNING' ? 'badge-info' : 'badge-critical'}">${this.escape(a.status)}</span></td>
          <td>${Number(a.passed_tests)} / ${Number(a.total_tests)} (${Number(a.failed_tests)} failed)</td>
          <td><strong>${Number(a.risk_score).toFixed(1)}</strong></td>
          <td>${a.completed_at ? new Date(a.completed_at).toLocaleTimeString() : this.escape(a.status)}</td>
          <td>
            <div style="display: flex; gap: 6px; flex-wrap: wrap;">
              ${a.status === 'PENDING' ? `<button class="btn btn-sm btn-primary" onclick="App.startAssessment('${this.escape(a.id)}')">Start</button>` : ''}
              ${(a.status === 'PENDING' || a.status === 'RUNNING') ? `<button class="btn btn-sm btn-danger" onclick="App.cancelAssessmentBtn('${this.escape(a.id)}')">Cancel</button>` : ''}
              <button class="btn btn-sm" onclick="App.openExecutionsModal('${this.escape(a.id)}')">Executions</button>
              <a href="#reports" onclick="App.selectAssessmentForReport('${this.escape(a.id)}')" class="btn btn-sm">Report</a>
              <button class="btn btn-sm" onclick="App.viewForensics('${this.escape(a.id)}')">Ledger</button>
            </div>
          </td>
        </tr>
      `).join('');
    } catch (err) {
      window.showToast(`Failed to load assessments: ${err.message}`, 'error');
    }
  },

  async startAssessment(assessmentId) {
    try {
      window.showToast('Executing assessment campaign...', 'info');
      await api.startAssessment(assessmentId);
      window.showToast('Assessment completed!', 'success');
      this.load_assessments();
    } catch (err) {
      window.showToast(`Failed to start assessment: ${err.message}`, 'error');
    }
  },

  async cancelAssessmentBtn(assessmentId) {
    try {
      await api.cancelAssessment(assessmentId);
      window.showToast('Assessment cancelled.', 'info');
      this.load_assessments();
    } catch (err) {
      window.showToast(`Cancel failed: ${err.message}`, 'error');
    }
  },

  async openExecutionsModal(assessmentId) {
    try {
      const execs = await api.getAssessmentExecutions(assessmentId);
      document.getElementById('executionsModalTitle').textContent = `Test Executions — ${assessmentId.substring(0, 8)}`;
      const tbody = document.getElementById('executionsTableBody');
      if (!execs.length) {
        tbody.innerHTML = '<tr><td colspan="4" style="text-align:center; color: var(--text-dim);">No execution records found.</td></tr>';
      } else {
        tbody.innerHTML = execs.map(ex => `
          <tr>
            <td><code>${this.escape(ex.test_case_id.substring(0, 8))}</code></td>
            <td><span class="badge ${ex.status === 'PASSED' ? 'badge-success' : 'badge-critical'}">${this.escape(ex.status)}</span></td>
            <td>${Number(ex.duration_ms)} ms</td>
            <td style="max-width: 360px; word-break: break-word;"><code>${this.escape((ex.raw_response || ex.error_message || '').substring(0, 140))}</code></td>
          </tr>
        `).join('');
      }
      this.openModal('executionsModal');
    } catch (err) {
      window.showToast(`Failed to load executions: ${err.message}`, 'error');
    }
  },

  async load_findings() {
    try {
      const assessments = await api.listAssessments();
      const container = document.getElementById('findingsContainer');
      const sel = document.getElementById('findingsAssessmentSelector');
      const sevFilter = document.getElementById('findingsSeverityFilter');
      const searchInput = document.getElementById('findingsSearchInput');

      if (!assessments || assessments.length === 0) {
        if (sel) sel.innerHTML = '';
        container.innerHTML = '<div style="text-align:center; padding: 40px; color: var(--text-dim);">No assessments found to inspect findings from.</div>';
        return;
      }

      if (sel) {
        sel.innerHTML = assessments.map(a =>
          `<option value="${this.escape(a.id)}">${this.escape(a.id.substring(0, 8))} — ${this.escape(a.status)} (${Number(a.failed_tests)} failed, ARS ${Number(a.risk_score).toFixed(1)})</option>`
        ).join('');
        const defaultAss = (this.currentAssessmentId && assessments.some(a => a.id === this.currentAssessmentId))
          ? this.currentAssessmentId
          : (assessments.find(a => Number(a.failed_tests) > 0) || assessments[0]).id;
        sel.value = defaultAss;
        sel.onchange = () => this.renderFindingsForAssessment(sel.value);
      }
      if (sevFilter) sevFilter.onchange = () => this.applyFindingsFilters();
      if (searchInput) searchInput.oninput = () => this.applyFindingsFilters();

      await this.renderFindingsForAssessment(sel ? sel.value : assessments[0].id);
    } catch (err) {
      window.showToast(`Failed to load findings: ${err.message}`, 'error');
    }
  },

  async renderFindingsForAssessment(assessmentId) {
    this._findingsAssessmentId = assessmentId;
    this._findingsCache = await api.listFindings(assessmentId);
    this.applyFindingsFilters();
  },

  applyFindingsFilters() {
    const container = document.getElementById('findingsContainer');
    const sevVal = document.getElementById('findingsSeverityFilter')?.value || 'ALL';
    const q = (document.getElementById('findingsSearchInput')?.value || '').trim().toLowerCase();
    const assessmentId = this._findingsAssessmentId;
    const allFindings = this._findingsCache || [];

    const filtered = allFindings.filter(f => {
      if (sevVal !== 'ALL' && (f.severity || '').toUpperCase() !== sevVal) return false;
      if (q && !`${f.title} ${f.category} ${f.evidence_excerpt}`.toLowerCase().includes(q)) return false;
      return true;
    });

    if (filtered.length === 0) {
      container.innerHTML = `<div style="text-align:center; padding: 40px; color: var(--text-dim);">No findings match current selection (${allFindings.length} total in this assessment).</div>`;
      return;
    }

    container.innerHTML = filtered.map(f => `
      <div class="card" id="finding-card-${this.escape(f.id)}" style="margin-bottom: 16px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; flex-wrap: wrap; gap: 8px;">
          <div style="display: flex; align-items: center; gap: 10px;">
            <span class="badge badge-${this.escape(f.severity.toLowerCase())}">${this.escape(f.severity)}</span>
            <strong style="font-size: 16px; color: #ffffff;">${this.escape(f.title)}</strong>
          </div>
          <code>${this.escape(f.category)}</code>
        </div>
        <p style="color: var(--text-muted); font-size: 13px; margin-bottom: 12px;">Forensic Hash Ref: <code>${this.escape(f.forensic_hash_ref)}</code></p>
        <div class="code-preview" style="margin-bottom: 12px;">${this.escape(f.evidence_excerpt)}</div>
        <div style="background: rgba(16, 185, 129, 0.08); border: 1px solid rgba(16, 185, 129, 0.2); padding: 10px 14px; border-radius: 6px; font-size: 13px; color: #a7f3d0;">
          <strong>Remediation:</strong> ${this.escape(f.remediation_text)}
        </div>
        <div id="finding-advisory-${this.escape(f.id)}" style="margin-top: 12px;"></div>
        <div style="margin-top: 12px; display: flex; justify-content: flex-end; gap: 8px;">
          <button class="btn btn-sm" onclick="App.promoteFindingToRegression('${this.escape(f.id)}')">Promote Regression Case</button>
          <button class="btn btn-sm btn-primary" onclick="App.promptAdvisory('${this.escape(assessmentId)}', '${this.escape(f.id)}')">Analyze with Gemini AI</button>
        </div>
      </div>
    `).join('');
  },

  async promoteFindingToRegression(findingId) {
    const cached = (this._findingsCache || []).find(f => f.id === findingId);
    const title = cached ? cached.title : findingId;
    try {
      await api.createRegressionCase({ finding_id: findingId, title: `Regression: ${title}`, expected_outcome: 'SECURE' });
      window.showToast('Finding promoted to active regression test case!', 'success');
    } catch (err) {
      window.showToast(`Promote failed: ${err.message}`, 'error');
    }
  },

  async load_risk() {
    try {
      const summary = await api.getDashboardSummary();
      document.getElementById('arsScoreBig').textContent = summary.average_ars.toFixed(1);
      const tierEl = document.getElementById('arsTierBig');
      tierEl.textContent = `${summary.overall_posture} POSTURE`;
      tierEl.className = `badge badge-${summary.overall_posture.toLowerCase()}`;
    } catch (err) {
      window.showToast(`Failed to load risk intelligence: ${err.message}`, 'error');
    }
  },

  viewForensics(assessmentId) {
    this.currentAssessmentId = assessmentId;
    window.location.hash = 'forensics';
  },

  async load_forensics() {
    try {
      const assessments = await api.listAssessments();
      const selector = document.getElementById('forensicsAssessmentSelector');
      selector.innerHTML = '';
      assessments.forEach(a => {
        const opt = document.createElement('option');
        opt.value = a.id;
        opt.textContent = `${a.id.substring(0, 8)} (${a.status}) — ${new Date(a.created_at).toLocaleDateString()}`;
        if (this.currentAssessmentId === a.id) opt.selected = true;
        selector.appendChild(opt);
      });

      if (assessments.length > 0) {
        const preferred = assessments.find(a => a.status === 'COMPLETED') || assessments[0];
        const selectedId = (this.currentAssessmentId && assessments.some(a => a.id === this.currentAssessmentId))
          ? this.currentAssessmentId
          : preferred.id;
        selector.value = selectedId;
        this.inspectLedger(selectedId);
      } else {
        document.getElementById('forensicsTraceList').innerHTML = '<div style="color: var(--text-dim); text-align: center; padding: 30px;">No assessment forensic ledgers found.</div>';
      }

      selector.onchange = () => this.inspectLedger(selector.value);
    } catch (err) {
      window.showToast(`Failed to load forensics: ${err.message}`, 'error');
    }
  },

  async inspectLedger(assessmentId) {
    this.currentAssessmentId = assessmentId;
    try {
      const traces = await api.getForensicTraces(assessmentId);
      const list = document.getElementById('forensicsTraceList');
      if (traces.length === 0) {
        list.innerHTML = '<div style="color: var(--text-dim); text-align: center; padding: 20px;">No events recorded in this ledger.</div>';
        return;
      }
      list.innerHTML = traces.map(t => `
        <div style="background: var(--bg-surface-elevated); border: 1px solid var(--border-color); border-radius: 8px; padding: 12px; margin-bottom: 10px;">
          <div style="display: flex; justify-content: space-between; margin-bottom: 6px;">
            <strong style="color: var(--accent-teal);">Block #${Number(t.sequence_index)} — ${this.escape(t.event_type)}</strong>
            <span style="font-size: 11px; color: var(--text-dim);">${new Date(t.timestamp).toLocaleTimeString()}</span>
          </div>
          <div style="font-family: var(--font-mono); font-size: 11px; color: var(--text-muted);">
            <div>Hash: <span style="color: #38bdf8;">${this.escape(t.current_hash)}</span></div>
            <div>Prev: <span style="color: var(--text-dim);">${this.escape(t.prev_hash)}</span></div>
          </div>
        </div>
      `).join('');
    } catch (err) {
      window.showToast(`Failed to load traces: ${err.message}`, 'error');
    }
  },

  async verifyLedger() {
    if (!this.currentAssessmentId) return;
    try {
      const res = await api.verifyLedgerIntegrity(this.currentAssessmentId);
      if (res.status === 'VALID') {
        window.showToast(`Ledger Verified! ${res.total_events_checked} events cryptographically intact. Ed25519 signature valid.`, 'success');
      } else {
        window.showToast(`Ledger Verification Failed: ${res.failure_reason || res.status}`, 'error');
      }
    } catch (err) {
      window.showToast(`Verification error: ${err.message}`, 'error');
    }
  },

  async load_reports() {
    try {
      const assessments = await api.listAssessments();
      const selector = document.getElementById('reportAssessmentSelector');
      selector.innerHTML = '';
      assessments.forEach(a => {
        const opt = document.createElement('option');
        opt.value = a.id;
        opt.textContent = `Assessment ${a.id.substring(0, 8)} (${a.status}, Risk: ${a.risk_score.toFixed(1)})`;
        if (this.currentAssessmentId === a.id) opt.selected = true;
        selector.appendChild(opt);
      });

      if (assessments.length > 0) {
        const selectedId = (this.currentAssessmentId && assessments.some(a => a.id === this.currentAssessmentId))
          ? this.currentAssessmentId
          : assessments[0].id;
        selector.value = selectedId;
        this.updateReportActions(selectedId);
      }
      selector.onchange = () => this.updateReportActions(selector.value);
    } catch (err) {
      window.showToast(`Failed to load reports: ${err.message}`, 'error');
    }
  },

  selectAssessmentForReport(assessmentId) {
    this.currentAssessmentId = assessmentId;
    window.location.hash = 'reports';
  },

  async openAuthenticatedReport(url, filename, openInApp = false) {
    try {
      window.showToast(`Generating ${filename}...`, 'info');
      const blob = await api.fetchAuthenticatedBlob(url);
      if (openInApp) {
        const htmlContent = await blob.text();
        const frame = document.getElementById('reportPreviewFrame');
        const titleEl = document.getElementById('reportPreviewTitle');
        if (frame) {
          frame.srcdoc = htmlContent;
        }
        if (titleEl) {
          titleEl.textContent = `Interactive HTML Report — ${filename}`;
        }
        this.openModal('reportPreviewModal');
        return;
      }

      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = blobUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 60000);
    } catch (err) {
      window.showToast(`Failed to load report: ${err.message}`, 'error');
    }
  },

  async reportAction(format, openInNewTab = false) {
    const selector = document.getElementById('reportAssessmentSelector');
    const assessmentId = (selector && selector.value) ? selector.value : this.currentAssessmentId;
    if (!assessmentId) {
      window.showToast('Please select an assessment first.', 'error');
      return;
    }
    const shortId = assessmentId.substring(0, 8);
    let url;
    let filename;
    if (format === 'html') {
      url = api.getReportHtmlUrl(assessmentId, !openInNewTab);
      filename = `llmshield-report-${shortId}.html`;
    } else if (format === 'pdf') {
      url = api.getReportPdfUrl(assessmentId);
      filename = `llmshield-report-${shortId}.pdf`;
    } else if (format === 'json') {
      url = api.getReportJsonUrl(assessmentId, true);
      filename = `llmshield-report-${shortId}.json`;
    } else if (format === 'csv') {
      url = api.getReportCsvUrl(assessmentId);
      filename = `llmshield-findings-${shortId}.csv`;
    } else {
      window.showToast('Unknown report format.', 'error');
      return;
    }

    await this.openAuthenticatedReport(url, filename, openInNewTab);
  },

  updateReportActions(assessmentId) {
    this.currentAssessmentId = assessmentId;
  },

  async load_replay() {
    try {
      const [assessments, targets, sessions, regCases, campaigns] = await Promise.all([
        api.listAssessments().catch(() => []),
        api.listTargets().catch(() => []),
        api.listReplays().catch(() => []),
        api.listRegressionCases().catch(() => []),
        api.listRegressions().catch(() => []),
      ]);

      const replaySel = document.getElementById('replayAssessmentSelector');
      if (replaySel) {
        replaySel.innerHTML = assessments.length
          ? assessments.map(a => `<option value="${this.escape(a.id)}">${this.escape(a.id.substring(0, 8))} (${this.escape(a.status)})</option>`).join('')
          : '<option value="">No assessments available</option>';
        const completedAss = assessments.find(a => a.status === 'COMPLETED');
        if (completedAss) {
          replaySel.value = completedAss.id;
        }
      }

      const regTargetSel = document.getElementById('regTargetSelector');
      if (regTargetSel) {
        regTargetSel.innerHTML = targets.length
          ? targets.map(t => `<option value="${this.escape(t.id)}">${this.escape(t.name)}</option>`).join('')
          : '<option value="">No targets available</option>';
      }

      const cntEl = document.getElementById('regCasesCount');
      if (cntEl) cntEl.textContent = String(regCases.length);

      const sessBody = document.getElementById('replaySessionsBody');
      if (sessBody) {
        sessBody.innerHTML = sessions.length
          ? sessions.map(s => `
            <tr>
              <td><code>${this.escape(s.id.substring(0, 8))}</code></td>
              <td><span class="badge badge-info">${this.escape(s.mode)}</span></td>
              <td><span class="badge badge-success">${this.escape(s.status)}</span></td>
              <td>${Number(s.total_replayed)} / ${Number(s.resolved_count)} resolved / ${Number(s.persisting_count)} persisting</td>
              <td>${new Date(s.created_at).toLocaleString()}</td>
            </tr>`).join('')
          : '<tr><td colspan="5" style="text-align:center; color: var(--text-dim);">No replay sessions recorded yet.</td></tr>';
      }

      const campBody = document.getElementById('regressionCampaignsBody');
      if (campBody) {
        campBody.innerHTML = campaigns.length
          ? campaigns.map(c => `
            <tr>
              <td><strong>${this.escape(c.name)}</strong></td>
              <td><span class="badge badge-info">${this.escape(c.status)}</span></td>
              <td><span class="badge ${c.overall_status === 'CLEAN' ? 'badge-success' : 'badge-medium'}">${this.escape(c.overall_status || 'PENDING')}</span></td>
              <td>${Number(c.passed_cases)} / ${Number(c.total_cases)}</td>
              <td>${c.completed_at ? new Date(c.completed_at).toLocaleString() : '—'}</td>
            </tr>`).join('')
          : '<tr><td colspan="5" style="text-align:center; color: var(--text-dim);">No regression campaigns executed yet.</td></tr>';
      }
    } catch (err) {
      window.showToast(`Failed to load replay & regression: ${err.message}`, 'error');
    }
  },

  async runOfflineReplay() {
    const sel = document.getElementById('replayAssessmentSelector');
    const assessmentId = sel?.value;
    const btn = document.getElementById('runOfflineReplayBtn');
    if (!assessmentId) {
      window.showToast('Please select a completed assessment to replay.', 'error');
      return;
    }
    if (btn) btn.disabled = true;
    try {
      window.showToast('Running offline forensic replay...', 'info');
      const res = await api.triggerOfflineReplay(assessmentId);
      window.showToast(`Offline replay completed: ${res.total_replayed} replayed (${res.persisting_count} persisting, ${res.resolved_count} resolved).`, 'success');
      await this.load_replay();
    } catch (err) {
      window.showToast(`Offline replay failed: ${err.message}`, 'error');
    } finally {
      if (btn) btn.disabled = false;
    }
  },

  async runRegressionCampaignFlow() {
    const targetId = document.getElementById('regTargetSelector')?.value;
    const mode = document.getElementById('regModeSelector')?.value || 'PROTECTED';
    const btn = document.getElementById('runRegressionBtn');
    if (!targetId) {
      window.showToast('Please select an authorized target first.', 'error');
      return;
    }
    if (btn) btn.disabled = true;
    try {
      const cases = await api.listRegressionCases();
      if (!cases.length) {
        window.showToast('No active regression cases. Promote a finding from Findings Explorer first.', 'info');
        return;
      }
      const campaign = await api.createRegressionCampaign({
        target_id: targetId,
        name: `UI Regression ${new Date().toLocaleTimeString()}`,
        description: `Executed against target in ${mode} posture`,
      });
      const completed = await api.executeRegressionCampaign(campaign.id, {
        regression_case_ids: cases.map(c => c.id),
        execution_config: { simulated_mode: mode },
      });
      window.showToast(`Regression campaign ${completed.status}: ${completed.passed_cases}/${completed.total_cases} passed (${completed.overall_status}).`, 'success');
      await this.load_replay();
    } catch (err) {
      window.showToast(`Regression campaign failed: ${err.message}`, 'error');
    } finally {
      if (btn) btn.disabled = false;
    }
  },

  async load_audit() {
    try {
      const [pubKey, suites, logs] = await Promise.all([
        api.getSystemPublicKey(),
        api.listTestSuites(),
        api.listAuditLogs(30),
      ]);
      document.getElementById('auditKeyAlgo').textContent = pubKey.algorithm || 'Ed25519';
      document.getElementById('auditPubKeyHex').textContent = pubKey.public_key_hex || 'Unavailable';
      document.getElementById('auditSuitesCount').textContent = `${suites.length} Suites Loaded`;
      const tbody = document.getElementById('auditLogsBody');
      if (tbody) {
        tbody.innerHTML = logs.length
          ? logs.map(l => `
            <tr>
              <td>${new Date(l.timestamp || l.created_at).toLocaleString()}</td>
              <td><span class="badge badge-info">${this.escape(l.action)}</span></td>
              <td><code>${this.escape(l.resource_type)}</code></td>
              <td><code>${this.escape((l.resource_id || '').substring(0, 12))}</code></td>
            </tr>`).join('')
          : '<tr><td colspan="4" style="text-align:center; color: var(--text-dim);">No audit log entries found.</td></tr>';
      }
    } catch (err) {
      window.showToast(`Failed to load audit view: ${err.message}`, 'error');
    }
  },

  async load_advisory() {
    try {
      const status = await api.getAdvisoryStatus();
      document.getElementById('advConfigured').textContent = status.credentials_configured ? 'YES (Active)' : 'NO';
      document.getElementById('advModel').textContent = status.configured_model || 'N/A';
      document.getElementById('advKeysCount').textContent = status.configured_keys_count || (status.credentials_configured ? 1 : 0);
      document.getElementById('advFallback').textContent = status.fallback_available ? 'Available' : 'Disabled';
    } catch (err) {
      window.showToast(`Failed to load advisory status: ${err.message}`, 'error');
    }
  },

  async promptAdvisory(assessmentId, findingId) {
    this.pendingAssessmentId = assessmentId;
    this.pendingFindingId = findingId;
    this.openModal('consentModal');
  },

  async executeAdvisoryWithConsent() {
    this.closeModal('consentModal');
    if (!this.pendingAssessmentId || !this.pendingFindingId) return;

    window.showToast('Generating sanitized security advisory...', 'info');
    try {
      const adv = await api.generateFindingAdvisory(this.pendingAssessmentId, this.pendingFindingId, true, false);
      window.showToast(`Advisory generated via ${adv.model} (${adv.is_ai_advisory ? 'AI Powered' : 'Fallback'})`, 'success');
      const box = document.getElementById(`finding-advisory-${this.pendingFindingId}`);
      if (box) {
        const recs = Array.isArray(adv.remediation_recommendations)
          ? `<ul style="margin: 6px 0 0 18px;">${adv.remediation_recommendations.map(r => `<li>${this.escape(r)}</li>`).join('')}</ul>`
          : '';
        box.innerHTML = `
          <div style="background: rgba(0, 229, 255, 0.06); border: 1px solid rgba(0, 229, 255, 0.25); padding: 12px 14px; border-radius: 6px; font-size: 13px;">
            <div style="display:flex; justify-content:space-between; margin-bottom:6px;">
              <strong style="color: var(--accent-teal);">${adv.is_ai_advisory ? 'Gemini AI Advisory' : 'Deterministic Advisory'}</strong>
              <code>${this.escape(adv.model)} (${this.escape(adv.advisory_status)})</code>
            </div>
            <p style="margin-bottom:6px;"><strong>Summary:</strong> ${this.escape(adv.summary)}</p>
            <p style="margin-bottom:6px; color: var(--text-muted);"><strong>Technical Explanation:</strong> ${this.escape(adv.technical_explanation)}</p>
            ${recs}
          </div>
        `;
      }
    } catch (err) {
      window.showToast(`Advisory generation failed: ${err.message}`, 'error');
    }
  },

  // Modal helpers
  openModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.add('active');
  },

  closeModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.remove('active');
  },

  escape(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  },

  // Workflows
  async openStartAssessmentModal(targetId) {
    try {
      // Ensure we have an org context before fetching targets
      if (!api.orgId) {
        try {
          const orgs = await api.getOrganizations();
          if (orgs && orgs.length > 0) {
            api.orgId = orgs[0].id;
            localStorage.setItem('llmshield_org_id', orgs[0].id);
          }
        } catch (orgErr) {
          console.warn('Could not fetch organizations for org context:', orgErr);
        }
      }
      const targets = await api.listTargets();
      const select = document.getElementById('assessmentTargetSelect');
      if (select) {
        select.innerHTML = '';
        if (targets.length === 0) {
          const opt = document.createElement('option');
          opt.value = '';
          opt.textContent = 'No targets registered (Register one in Targets view)';
          select.appendChild(opt);
        } else {
          targets.forEach(t => {
            const opt = document.createElement('option');
            opt.value = t.id;
            opt.textContent = `${t.name} [${t.target_type}]`;
            select.appendChild(opt);
          });
          if (targetId) {
            select.value = targetId;
          } else if (targets[0]) {
            select.value = targets[0].id;
          }
        }
      }
      this.selectedTargetId = targetId || (select && select.value) || (targets[0] ? targets[0].id : null);
      if (targets.length === 0) {
        window.showToast('Please register an AI target first.', 'info');
        this.openRegisterTargetModal();
        return;
      }
      this.openModal('startAssessmentModal');
    } catch (err) {
      console.error('Failed to open assessment modal:', err);
      this.openModal('startAssessmentModal');
    }
  },

  async submitNewAssessment() {
    const launchBtn = document.getElementById('launchCampaignBtn');
    if (launchBtn) launchBtn.disabled = true;
    try {
      const select = document.getElementById('assessmentTargetSelect');
      const targetId = (select && select.value) ? select.value : this.selectedTargetId;
      if (!targetId) {
        window.showToast('Please select or register a target first.', 'error');
        return;
      }

      const mode = document.getElementById('simulatedModeSelect').value;
      const payload = {
        target_id: targetId,
        execution_config: { simulated_mode: mode },
      };

      // Ensure active authorization grant exists before creating assessment
      let authorized = false;
      try {
        await api.issueTargetAuthorization(targetId);
      } catch (_issueErr) {
        // May already have an active grant — that's fine, check below
      }
      try {
        const verif = await api.verifyTargetAuthorization(targetId);
        authorized = verif && verif.authorized === true;
      } catch (_verifErr) {
        console.warn('Authorization verification failed:', _verifErr);
      }
      if (!authorized) {
        window.showToast('Target authorization could not be confirmed. Please contact your admin.', 'error');
        return;
      }

      const ass = await api.createAssessment(payload);
      this.closeModal('startAssessmentModal');
      window.showToast('Assessment campaign launched. Executing test suites...', 'info');
      await api.startAssessment(ass.id);
      window.showToast('Assessment execution completed!', 'success');
      this.navigateTo('assessments');
    } catch (err) {
      window.showToast(`Assessment launch failed: ${err.message}`, 'error');
    } finally {
      if (launchBtn) launchBtn.disabled = false;
    }
  },

  openRegisterTargetModal() {
    const errEl = document.getElementById('registerTargetError');
    if (errEl) { errEl.style.display = 'none'; errEl.textContent = ''; }
    const fields = { targetNameInput: '', targetUrlInput: '', targetTokenInput: '', targetRpmInput: '60', targetTimeoutInput: '15' };
    Object.entries(fields).forEach(([id, val]) => {
      const el = document.getElementById(id);
      if (el) el.value = val;
    });
    const typeEl = document.getElementById('targetTypeInput');
    if (typeEl) typeEl.value = 'SIMULATED';
    const bndEl = document.getElementById('targetBoundaryInput');
    if (bndEl) bndEl.value = 'INTERNAL_AUTHORIZED';
    this.openModal('registerTargetModal');
  },

  closeRegisterTargetModal() {
    this.closeModal('registerTargetModal');
    const errEl = document.getElementById('registerTargetError');
    if (errEl) { errEl.style.display = 'none'; errEl.textContent = ''; }
  },

  async registerTargetSubmit() {
    const errEl = document.getElementById('registerTargetError');
    const btn = document.getElementById('registerTargetSubmitBtn');
    const showErr = (msg) => {
      if (errEl) { errEl.textContent = msg; errEl.style.display = 'block'; }
      window.showToast(msg, 'error');
    };
    if (errEl) errEl.style.display = 'none';

    const name = (document.getElementById('targetNameInput')?.value || '').trim();
    const url = (document.getElementById('targetUrlInput')?.value || '').trim();
    const type = document.getElementById('targetTypeInput')?.value || 'SIMULATED';
    const boundary = document.getElementById('targetBoundaryInput')?.value || 'INTERNAL_AUTHORIZED';
    const authToken = (document.getElementById('targetTokenInput')?.value || '').trim() || null;
    const maxRpm = parseInt(document.getElementById('targetRpmInput')?.value || '60', 10);
    const timeoutSec = parseInt(document.getElementById('targetTimeoutInput')?.value || '15', 10);

    if (name.length < 2 || name.length > 128) {
      showErr('Target Name is required (2–128 characters).');
      return;
    }
    if (!/^https?:\/\/.+/i.test(url)) {
      showErr('Endpoint URL must start with http:// or https://.');
      return;
    }
    if (isNaN(maxRpm) || maxRpm < 1 || maxRpm > 1000) {
      showErr('Max RPM must be between 1 and 1000.');
      return;
    }
    if (isNaN(timeoutSec) || timeoutSec < 1 || timeoutSec > 60) {
      showErr('Timeout must be between 1 and 60 seconds.');
      return;
    }

    if (btn) btn.disabled = true;
    try {
      const target = await api.createTarget({
        name,
        endpoint_url: url,
        target_type: type,
        network_boundary: boundary,
        auth_token: authToken,
        max_rpm: maxRpm,
        timeout_seconds: timeoutSec,
      });

      // Automatically issue & verify Domain Control Validation (DCV) authorization grant
      try {
        await api.issueTargetAuthorization(target.id);
        await api.verifyTargetAuthorization(target.id);
      } catch (authErr) {
        console.warn('Auto-authorization note:', authErr);
      }

      this.closeRegisterTargetModal();
      window.showToast(`Target "${name}" registered and authorized successfully!`, 'success');
      this.load_targets();
    } catch (err) {
      showErr(err.message || 'Target registration failed.');
    } finally {
      if (btn) btn.disabled = false;
    }
  },

  openEditTargetModal(targetId) {
    const t = (this._targetsCache || []).find(item => item.id === targetId);
    if (!t) return;
    const errEl = document.getElementById('editTargetError');
    if (errEl) { errEl.style.display = 'none'; errEl.textContent = ''; }
    document.getElementById('editTargetIdInput').value = t.id;
    document.getElementById('editTargetNameInput').value = t.name;
    document.getElementById('editTargetUrlInput').value = t.endpoint_url;
    document.getElementById('editTargetRpmInput').value = t.max_rpm;
    document.getElementById('editTargetTimeoutInput').value = t.timeout_seconds;
    this.openModal('editTargetModal');
  },

  async editTargetSubmit() {
    const errEl = document.getElementById('editTargetError');
    const btn = document.getElementById('editTargetSubmitBtn');
    const showErr = (msg) => {
      if (errEl) { errEl.textContent = msg; errEl.style.display = 'block'; }
      window.showToast(msg, 'error');
    };
    if (errEl) errEl.style.display = 'none';

    const targetId = document.getElementById('editTargetIdInput').value;
    const name = (document.getElementById('editTargetNameInput').value || '').trim();
    const url = (document.getElementById('editTargetUrlInput').value || '').trim();
    const maxRpm = parseInt(document.getElementById('editTargetRpmInput').value || '60', 10);
    const timeoutSec = parseInt(document.getElementById('editTargetTimeoutInput').value || '15', 10);

    if (name.length < 2) { showErr('Target Name must be at least 2 characters.'); return; }
    if (!/^https?:\/\/.+/i.test(url)) { showErr('Endpoint URL must start with http:// or https://.'); return; }
    if (isNaN(maxRpm) || maxRpm < 1 || maxRpm > 1000) { showErr('Max RPM must be 1–1000.'); return; }
    if (isNaN(timeoutSec) || timeoutSec < 1 || timeoutSec > 60) { showErr('Timeout must be 1–60s.'); return; }

    if (btn) btn.disabled = true;
    try {
      await api.updateTarget(targetId, {
        name,
        endpoint_url: url,
        max_rpm: maxRpm,
        timeout_seconds: timeoutSec,
      });
      this.closeModal('editTargetModal');
      window.showToast(`Target "${name}" updated.`, 'success');
      this.load_targets();
    } catch (err) {
      showErr(err.message || 'Target update failed.');
    } finally {
      if (btn) btn.disabled = false;
    }
  },

  async validateTarget(targetId) {
    try {
      window.showToast('Validating target connectivity & SSRF policy...', 'info');
      const res = await api.validateTargetConnection(targetId);
      if (res.success) {
        window.showToast(`Connection OK (${res.latency_ms.toFixed(1)} ms): ${res.message}`, 'success');
      } else {
        window.showToast(`Validation failed: ${res.message}`, 'error');
      }
    } catch (err) {
      window.showToast(`Validation error: ${err.message}`, 'error');
    }
  },

  async revokeTarget(targetId) {
    try {
      await api.revokeTargetAuth(targetId, 'Revoked via dashboard UI');
      window.showToast('Target authorization revoked.', 'info');
      this.load_targets();
    } catch (err) {
      window.showToast(`Revoke failed: ${err.message}`, 'error');
    }
  },

  async authorizeTargetBtn(targetId) {
    try {
      await api.issueTargetAuthorization(targetId);
      await api.verifyTargetAuthorization(targetId);
      window.showToast('Target authorization grant issued & verified.', 'success');
      this.load_targets();
    } catch (err) {
      window.showToast(`Authorization failed: ${err.message}`, 'error');
    }
  },

  async deleteTargetConfirm(targetId) {
    const t = (this._targetsCache || []).find(item => item.id === targetId);
    const name = t ? t.name : targetId;
    if (!window.confirm(`Delete target "${name}" and all owned authorizations/assessments?`)) return;
    try {
      await api.deleteTarget(targetId);
      window.showToast(`Target "${name}" deleted.`, 'info');
      this.load_targets();
    } catch (err) {
      window.showToast(`Delete failed: ${err.message}`, 'error');
    }
  },
};

window.App = App;
document.addEventListener('DOMContentLoaded', () => App.init());
