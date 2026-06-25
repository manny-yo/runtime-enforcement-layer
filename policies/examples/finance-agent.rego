package scopelock.tenant.finance

import future.keywords.if

default allow := false
default flag := false

deny[msg] if {
    input.tool == "crm_api"
    input.action == "write"
    msg := "CRM write operations denied for finance agents"
}

flag[msg] if {
    input.tool == "text_generation"
    msg := "Text generation flagged for finance agents"
}

allow if {
    input.tool == "crm_api"
    input.action == "read"
    startswith(input.resource, "/v1/customers")
}
