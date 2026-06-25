export class RemitViolation extends Error {
  verdict;
  riskScore;

  constructor(reasoning, verdict = 'block', riskScore = 1.0) {
    super(reasoning);
    this.name = 'RemitViolation';
    this.verdict = verdict;
    this.riskScore = riskScore;
  }
}

export class RemitClient {
  constructor({
    gatewayUrl = 'http://localhost:8443',
    organisationId = '',
    sessionId = '',
    passportId = null,
    tokenJwt = null,
    cert = null,
    ca = null,
    signingSecret = null,
  } = {}) {
    this.gatewayUrl = gatewayUrl.replace(/\/$/, '');
    this.organisationId = organisationId;
    this.sessionId = sessionId;
    this.passportId = passportId;
    this.tokenJwt = tokenJwt;
    this.cert = cert;
    this.ca = ca;
    this.signingSecret = signingSecret;
  }

  async enforce(action) {
    const payload = {
      action,
      organisation_id: this.organisationId,
      session_id: this.sessionId,
      passport_id: this.passportId,
      token_jwt: this.tokenJwt,
    };
    const resp = await this._post('/v1/enforce', payload);
    return resp;
  }

  async intercept(tool, params = {}) {
    const payload = {
      organisation_id: this.organisationId,
      session_id: this.sessionId,
      tool_name: tool,
      parameters: params,
      passport_id: this.passportId,
      token_jwt: this.tokenJwt,
    };
    const json = await this._post('/v1/intercept', payload);
    return json.data;
  }

  async _post(path, payload) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.signingSecret) {
      const crypto = await import('node:crypto');
      const body = JSON.stringify(payload);
      const sig = crypto.createHmac('sha256', this.signingSecret).update(body).digest('hex');
      headers['X-Remit-Signature'] = `sha256=${sig}`;
    }

    let agent;
    if (this.cert || this.ca) {
      const https = await import('node:https');
      const fs = await import('node:fs');
      agent = new https.Agent({
        cert: this.cert ? fs.readFileSync(this.cert) : undefined,
        key: this.cert ? fs.readFileSync(this.cert.replace('.crt', '.key')) : undefined,
        ca: this.ca ? fs.readFileSync(this.ca) : undefined,
      });
    }

    const resp = await fetch(`${this.gatewayUrl}${path}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      agent,
    });
    if (!resp.ok) {
      throw new Error(`Gateway error ${resp.status}`);
    }
    return resp.json();
  }
}

export class EnforceResult {
  constructor(data) {
    this.decision = data.decision;
    this.executed = data.executed;
    this.reason = data.reason;
    this.riskScore = data.risk_score ?? 0;
    this.actionId = data.action_id;
    this.eventId = data.event_id;
  }

  execute(broker, ...args) {
    if (!this.executed) {
      throw new RemitViolation(this.reason, this.decision, this.riskScore);
    }
    return broker(...args);
  }
}

export class InterceptResult {
  constructor(data) {
    this.actionId = data.action_id;
    this.verdict = data.verdict;
    this.riskScore = data.risk_score ?? 0;
    this.reasoning = data.reasoning ?? '';
    this.executed = data.executed ?? false;
    this.eventId = data.event_id;
    this.capability = data.capability;
  }

  execute(broker, ...args) {
    if (!this.executed) {
      throw new RemitViolation(this.reasoning, this.verdict, this.riskScore);
    }
    return broker(...args);
  }
}
