"""Example: REMIT gateway Python SDK usage."""

from remit_gateway import RemitClient, Action


def main():
    client = RemitClient(
        gateway_url="http://localhost:8443",
        organisation_id="your-org-uuid",
        session_id="sess_example",
        passport_id="ppt_example",
    )

    # New Action API
    result = client.enforce(Action(
        tool="crm_api",
        operation="GET",
        resource="/v1/customers",
    ))
    print(f"Decision: {result.decision} executed={result.executed}")

    def call_crm():
        print("CRM API would execute here")

    result.execute(call_crm)

    # ScopeLock-compatible intercept
    intercept = client.intercept("crm_api", {"method": "GET", "resource": "/v1/customers"})
    print(f"Verdict: {intercept.verdict} executed={intercept.executed}")


if __name__ == "__main__":
    main()
