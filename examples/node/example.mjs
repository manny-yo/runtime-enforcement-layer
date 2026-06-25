import { RemitClient } from '../../sdks/node/index.js';

const client = new RemitClient({
  gatewayUrl: 'http://localhost:8443',
  organisationId: 'your-org-uuid',
  sessionId: 'sess_example',
  passportId: 'ppt_example',
});

// New Action API
const result = await client.enforce({
  tool: 'crm_api',
  operation: 'GET',
  resource: '/v1/customers',
});
console.log(`Decision: ${result.decision} executed=${result.executed}`);

// ScopeLock-compatible intercept
const intercept = await client.intercept('crm_api', {
  method: 'GET',
  resource: '/v1/customers',
});
console.log(`Verdict: ${intercept.verdict} executed=${intercept.executed}`);
