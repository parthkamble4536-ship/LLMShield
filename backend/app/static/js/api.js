/**
 * LLMShield API Client
 * Manages JWT tokens, tenant organization context, RFC 7807 error parsing, and API endpoints.
 */

class ApiClient {
  constructor() {
    this.baseUrl = window.location.origin;
    this.token = localStorage.getItem('llmshield_token');
    this.orgId = localStorage.getItem('llmshield_org_id');
    this.user = JSON.parse(localStorage.getItem('llmshield_user') || 'null');
  }

  setSession(token, user, orgId) {
    this.token = token;
    this.user = user;
    this.orgId = orgId;
    localStorage.setItem('llmshield_token', token);
    localStorage.setItem('llmshield_user', JSON.stringify(user));
    if (orgId) {
      localStorage.setItem('llmshield_org_id', orgId);
    }
  }

  clearSession() {
    this.token = null;
    this.user = null;
    this.orgId = null;
    localStorage.removeItem('llmshield_token');
    localStorage.removeItem('llmshield_user');
    localStorage.removeItem('llmshield_org_id');
  }

  async request(endpoint, options = {}) {
    const headers = {
      'Accept': 'application/json',
      ...options.headers,
    };

    const requestToken = this.token;
    if (requestToken) {
      headers['Authorization'] = `Bearer ${requestToken}`;
    }

    if (this.orgId) {
      headers['X-Organization-ID'] = this.orgId;
    }

    if (options.body && !(options.body instanceof FormData) && typeof options.body === 'object') {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }

    const url = endpoint.startsWith('http') ? endpoint : `${this.baseUrl}${endpoint}`;

    try {
      const response = await fetch(url, { ...options, headers });

      if (response.status === 401) {
        const isAuthEndpoint =
          endpoint.startsWith('/api/v1/auth/login') || endpoint.startsWith('/api/v1/auth/register');
        let errDetail = 'Authentication required';
        try {
          const errData = await response.json();
          errDetail = errData.detail || errData.title || errDetail;
        } catch (_) {}
        // Only invalidate session if this response belongs to the active token
        if (!isAuthEndpoint && this.token && this.token === requestToken) {
          this.clearSession();
          window.showToast('Session expired. Please sign in.', 'error');
          window.dispatchEvent(new CustomEvent('auth-required'));
        }
        throw new Error(errDetail);
      }

      if (!response.ok) {
        let errDetail = `HTTP ${response.status} ${response.statusText}`;
        try {
          const errData = await response.json();
          errDetail = errData.detail || errData.title || errDetail;
        } catch (_) {}
        throw new Error(errDetail);
      }

      const contentType = response.headers.get('content-type') || '';
      if (contentType.includes('application/json')) {
        return await response.json();
      }
      return await response.text();
    } catch (err) {
      console.error(`API Error [${endpoint}]:`, err);
      throw err;
    }
  }

  // Auth & Profile
  async register(username, email, password) {
    return await this.request('/api/v1/auth/register', {
      method: 'POST',
      body: { username, email, password },
    });
  }

  async login(email, password) {
    const data = await this.request('/api/v1/auth/login', {
      method: 'POST',
      body: { username_or_email: email, email, password },
    });
    const defaultOrg = data.user?.default_org_id || null;
    this.setSession(data.access_token, data.user || null, defaultOrg);
    return data;
  }

  async getMe() {
    return await this.request('/api/v1/auth/me');
  }

  async getOrganizations() {
    return await this.request('/api/v1/organizations/');
  }

  async createOrganization(orgData) {
    return await this.request('/api/v1/organizations/', {
      method: 'POST',
      body: orgData,
    });
  }

  async getOrganization(orgId) {
    return await this.request(`/api/v1/organizations/${orgId}`);
  }

  async updateOrganization(orgId, orgData) {
    return await this.request(`/api/v1/organizations/${orgId}`, {
      method: 'PATCH',
      body: orgData,
    });
  }

  async listOrganizationMembers(orgId) {
    return await this.request(`/api/v1/organizations/${orgId}/members`);
  }

  // Dashboard
  async getDashboardSummary() {
    return await this.request('/api/v1/dashboard/summary');
  }

  // Targets
  async listTargets() {
    return await this.request('/api/v1/targets/');
  }

  async getTarget(targetId) {
    return await this.request(`/api/v1/targets/${targetId}`);
  }

  async createTarget(targetData) {
    return await this.request('/api/v1/targets/', {
      method: 'POST',
      body: targetData,
    });
  }

  async updateTarget(targetId, targetData) {
    return await this.request(`/api/v1/targets/${targetId}`, {
      method: 'PUT',
      body: targetData,
    });
  }

  async deleteTarget(targetId) {
    return await this.request(`/api/v1/targets/${targetId}`, {
      method: 'DELETE',
    });
  }

  async validateTargetConnection(targetId) {
    return await this.request(`/api/v1/targets/${targetId}/validate-connection`, {
      method: 'POST',
    });
  }

  async issueTargetAuthorization(targetId, data = {}) {
    const randPart = (typeof crypto !== 'undefined' && crypto.randomUUID)
      ? crypto.randomUUID().replace(/-/g, '').slice(0, 16)
      : (Math.random().toString(36).substring(2) + Math.random().toString(36).substring(2)).slice(0, 16);
    const nonce = `auth-nonce-${randPart}`;
    return await this.request(`/api/v1/targets/${targetId}/authorizations`, {
      method: 'POST',
      body: {
        authorization_type: data.authorization_type || 'DCV_CHALLENGE',
        authorization_nonce: data.authorization_nonce || nonce,
        permitted_scopes: data.permitted_scopes || { permitted_categories: ['ALL'] },
        valid_days: data.valid_days || 30,
      },
    });
  }

  async verifyTargetAuthorization(targetId) {
    return await this.request(`/api/v1/targets/${targetId}/authorizations/verify`, {
      method: 'POST',
    });
  }

  async authorizeTarget(targetId, authData) {
    return await this.issueTargetAuthorization(targetId, authData);
  }

  async revokeTargetAuth(targetId, reason = 'Administrative revocation') {
    return await this.request(`/api/v1/targets/${targetId}/revoke?reason=${encodeURIComponent(reason)}`, {
      method: 'POST',
    });
  }

  // Assessments
  async listAssessments() {
    return await this.request('/api/v1/assessments/');
  }

  async getAssessment(id) {
    return await this.request(`/api/v1/assessments/${id}`);
  }

  async createAssessment(payload) {
    return await this.request('/api/v1/assessments/', {
      method: 'POST',
      body: payload,
    });
  }

  async startAssessment(id) {
    return await this.request(`/api/v1/assessments/${id}/start`, {
      method: 'POST',
    });
  }

  async cancelAssessment(id) {
    return await this.request(`/api/v1/assessments/${id}/cancel`, {
      method: 'POST',
    });
  }

  async listFindings(assessmentId) {
    return await this.request(`/api/v1/assessments/${assessmentId}/findings`);
  }

  async getFinding(findingId) {
    return await this.request(`/api/v1/assessments/findings/${findingId}`);
  }

  async getAssessmentExecutions(assessmentId) {
    return await this.request(`/api/v1/assessments/${assessmentId}/executions`);
  }

  // Test Suites
  async listTestSuites() {
    return await this.request('/api/v1/test-suites/');
  }

  // Forensics
  async getForensicTraces(assessmentId) {
    return await this.request(`/api/v1/forensics/assessments/${assessmentId}/traces`);
  }

  async verifyLedgerIntegrity(assessmentId) {
    return await this.request(`/api/v1/forensics/assessments/${assessmentId}/verify`, {
      method: 'POST',
    });
  }

  // Replay & Regression
  async listReplays(assessmentId = '') {
    const q = assessmentId ? `?assessment_id=${encodeURIComponent(assessmentId)}` : '';
    return await this.request(`/api/v1/replay/sessions${q}`);
  }

  async triggerOfflineReplay(assessmentId) {
    return await this.request(`/api/v1/replay/assessments/${assessmentId}/offline`, {
      method: 'POST',
      body: {},
    });
  }

  async triggerLiveRetest(assessmentId) {
    return await this.request(`/api/v1/replay/assessments/${assessmentId}/live-retest`, {
      method: 'POST',
      body: {},
    });
  }

  async getReplayComparisons(sessionId) {
    return await this.request(`/api/v1/replay/sessions/${sessionId}/comparisons`);
  }

  async listRegressionCases() {
    return await this.request('/api/v1/regression/cases');
  }

  async createRegressionCase(payload) {
    return await this.request('/api/v1/regression/cases', {
      method: 'POST',
      body: payload,
    });
  }

  async listRegressions() {
    return await this.request('/api/v1/regression/campaigns');
  }

  async createRegressionCampaign(payload) {
    return await this.request('/api/v1/regression/campaigns', {
      method: 'POST',
      body: payload,
    });
  }

  async executeRegressionCampaign(campaignId, payload = {}) {
    return await this.request(`/api/v1/regression/campaigns/${campaignId}/run`, {
      method: 'POST',
      body: payload,
    });
  }

  // Audit & System
  async listAuditLogs(limit = 50) {
    return await this.request(`/api/v1/audit-logs/?limit=${limit}`);
  }

  async getSystemStatus() {
    return await this.request('/api/v1/system/status');
  }

  async getSystemPublicKey() {
    return await this.request('/api/v1/system/public-key');
  }

  // Advisory (Gemini)
  async getAdvisoryStatus() {
    return await this.request('/api/v1/advisory/status');
  }

  async generateFindingAdvisory(assessmentId, findingId, userConsent = true, forceRefresh = false) {
    return await this.request(`/api/v1/assessments/${assessmentId}/findings/${findingId}/advisory`, {
      method: 'POST',
      body: { user_consent: userConsent, force_refresh: forceRefresh },
    });
  }

  async generateExecutiveSummary(assessmentId, userConsent = true, forceRefresh = false) {
    return await this.request(`/api/v1/assessments/${assessmentId}/executive-summary`, {
      method: 'POST',
      body: { user_consent: userConsent, force_refresh: forceRefresh },
    });
  }

  // Reports
  async fetchAuthenticatedBlob(url) {
    const headers = {};
    const requestToken = this.token;
    if (requestToken) {
      headers['Authorization'] = `Bearer ${requestToken}`;
    }
    if (this.orgId) {
      headers['X-Organization-ID'] = this.orgId;
    }

    const response = await fetch(url, { headers });
    if (response.status === 401) {
      if (this.token && this.token === requestToken) {
        this.clearSession();
        window.showToast('Session expired. Please sign in.', 'error');
        window.dispatchEvent(new CustomEvent('auth-required'));
      }
      throw new Error('Authentication required');
    }
    if (!response.ok) {
      let errDetail = `HTTP ${response.status} ${response.statusText}`;
      try {
        const errData = await response.json();
        errDetail = errData.detail || errData.title || errDetail;
      } catch (_) {}
      throw new Error(errDetail);
    }
    return await response.blob();
  }

  getReportHtmlUrl(assessmentId, download = false) {
    return `${this.baseUrl}/api/v1/assessments/${assessmentId}/report/html${download ? '?download=true' : ''}`;
  }

  getReportPdfUrl(assessmentId) {
    return `${this.baseUrl}/api/v1/assessments/${assessmentId}/report/pdf`;
  }

  getReportJsonUrl(assessmentId, download = true) {
    return `${this.baseUrl}/api/v1/assessments/${assessmentId}/report/json${download ? '?download=true' : ''}`;
  }

  getReportCsvUrl(assessmentId) {
    return `${this.baseUrl}/api/v1/assessments/${assessmentId}/report/csv`;
  }
}

window.api = new ApiClient();

// Toast Notifications
window.showToast = function(message, type = 'info') {
  const container = document.getElementById('toastContainer');
  if (!container) return;

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;

  const iconSpan = document.createElement('span');
  iconSpan.className = 'toast-icon';
  iconSpan.textContent = type === 'error' ? '⚠️' : type === 'success' ? '✅' : 'ℹ️';

  const msgSpan = document.createElement('span');
  msgSpan.textContent = String(message ?? '');

  toast.appendChild(iconSpan);
  toast.appendChild(msgSpan);

  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(10px)';
    setTimeout(() => toast.remove(), 200);
  }, 4000);
};
