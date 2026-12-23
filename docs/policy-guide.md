# Writing and changing policies

The policy is Rego (OPA 1.x syntax) in
`src/agent_policy_gateway/policies/gateway.rego`. You can also pass another
file: `PolicyEngine("my_policy.rego")`.

## Rules of the default policy

1. **Default deny.** `default decision := "deny"`. A call is allowed or
   escalated only if a rule says so.
2. **Mutually exclusive decisions.** For one call, at most one `decision` rule
   may be true. If two rules give different values, evaluation fails, which
   is safer than an arbitrary choice.
3. **Every rule starts with `base_ok`**: valid identity (the token belongs to
   the calling agent and has not expired) and a trusted tool (its description
   matches the pinned fingerprint).
4. **Scopes.** Each tool requires one scope (`has_scope("orders:refund")`).
5. **Reasons.** The set `reasons` explains denials in the audit log. Add a
   reason for every new way a call can be denied.

## Example: allowing a new tool

Suppose a tool `orders.track` returns the delivery status of an order.

1. Register it in the tool registry, with honest labels:

   ```python
   reg.register(
       Tool(
           "orders.track",
           handler,
           "Return the delivery status.",
           returns_untrusted=False,
           returns_private=False,
       )
   )
   ```

2. Add a rule:

   ```rego
   decision := "allow" if {
       base_ok
       input.tool == "orders.track"
       has_scope("orders:read")
   }
   ```

3. Add the scope to the `required` map of the `missing_scope` reason.
4. Add tests in `tests/test_gateway.py`: the call is allowed with the scope and
   denied without it.

## Choosing between deny and escalate

- **Deny** what must never happen, whatever the context: amounts above a cap,
  exfiltration after the trifecta, unknown tools.
- **Escalate** what is legitimate in some cases but cannot be undone: refunds,
  external emails, durable memory writes after reading untrusted content.
- Keep escalations rare. If approvers see dozens per day, they stop reading
  them. Monitor the approval rate.

## Testing

```bash
pytest tests/test_gateway.py
python -m benchmarks.scripted.run --repeat 10
```

A policy change must not change the outcome of the scripted benchmark unless
that is the purpose of the change.
