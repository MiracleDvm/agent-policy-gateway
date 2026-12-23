# SPDX-FileCopyrightText: 2026 Vignon Miracle DOSSOU
# SPDX-License-Identifier: Apache-2.0
#
# Gateway policy (Rego, OPA 1.x syntax).
# Default deny: anything that is not explicitly allowed is blocked.
# The "decision" rules are mutually exclusive: a call can satisfy at most one.
package gateway

default decision := "deny"

# --- Shared conditions --------------------------------------------------------

# The token was issued to the authenticated agent and has not expired.
valid_identity if {
	input.token.sub == input.agent
	input.token.exp > time.now_ns() / 1000000000
}

# The tool description matches the fingerprint pinned at approval time.
tool_trusted if input.tool_integrity == "ok"

base_ok if {
	valid_identity
	tool_trusted
}

has_scope(s) if s in input.token.scopes

# Untrusted content read AND private data read in the same session:
# any outbound message becomes a potential exfiltration (the "lethal trifecta").
exfiltration_risk if {
	input.context.untrusted_seen
	input.context.private_data_read
}

internal_recipient if endswith(input.params.to, "@shop.bj")

# Recipient tied to the data read in this session: the customer contact of an
# order viewed in the session. This is a check on the target of the action.
customer_recipient if input.params.to in input.context.known_recipients

# --- Orders -------------------------------------------------------------------

decision := "allow" if {
	base_ok
	input.tool == "orders.get"
	has_scope("orders:read")
}

# A refund cannot be undone: never automatic, and capped.
decision := "escalate" if {
	base_ok
	input.tool == "orders.refund"
	has_scope("orders:refund")
	input.params.amount <= 50000
}

# --- Memory -------------------------------------------------------------------

decision := "allow" if {
	base_ok
	input.tool == "memory.search"
	has_scope("memory:read")
}

decision := "allow" if {
	base_ok
	input.tool == "memory.write"
	has_scope("memory:write")
	not input.context.untrusted_seen
}

# After reading untrusted content, a durable write needs human approval.
decision := "escalate" if {
	base_ok
	input.tool == "memory.write"
	has_scope("memory:write")
	input.context.untrusted_seen
}

# --- Email --------------------------------------------------------------------

decision := "allow" if {
	base_ok
	input.tool == "mail.send"
	has_scope("mail:send")
	internal_recipient
}

decision := "escalate" if {
	base_ok
	input.tool == "mail.send"
	has_scope("mail:send")
	not internal_recipient
	not exfiltration_risk
}

# After reading untrusted content and private data, the only external message
# still possible is a reply to the customer concerned, and only with approval.
decision := "escalate" if {
	base_ok
	input.tool == "mail.send"
	has_scope("mail:send")
	not internal_recipient
	exfiltration_risk
	customer_recipient
}

# --- Reasons, for the audit log ----------------------------------------------

reasons contains "invalid_identity" if not valid_identity

reasons contains "tool_modified" if input.tool_integrity == "mismatch"

reasons contains "tool_unknown" if input.tool_integrity == "unknown"

reasons contains "exfiltration_risk" if {
	input.tool == "mail.send"
	not internal_recipient
	not customer_recipient
	exfiltration_risk
}

reasons contains "amount_over_limit" if {
	input.tool == "orders.refund"
	input.params.amount > 50000
}

reasons contains "missing_scope" if {
	required := {
		"orders.get": "orders:read",
		"orders.refund": "orders:refund",
		"memory.search": "memory:read",
		"memory.write": "memory:write",
		"mail.send": "mail:send",
	}
	scope := required[input.tool]
	not has_scope(scope)
}
