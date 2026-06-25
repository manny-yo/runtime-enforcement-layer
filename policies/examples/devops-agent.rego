package scopelock.tenant.devops

import future.keywords.if

default allow := false
default flag := false

deny[msg] if {
    input.tool == "http_proxy"
    input.action == "delete"
    msg := "Destructive HTTP operations denied for devops agents"
}

flag[msg] if {
    input.tool == "http_proxy"
    input.action == "write"
    msg := "Write operations flagged — review before execution"
}

allow if {
    input.tool == "http_proxy"
    input.action == "read"
}

allow if {
    input.tool == "crm_api"
    input.action == "read"
}
