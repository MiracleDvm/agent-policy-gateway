# Politique de la passerelle (Rego, syntaxe OPA 1.x).
# Refus par défaut : tout ce qui n'est pas explicitement permis est bloqué.
# Les règles « decision » sont mutuellement exclusives : un même appel ne peut
# en satisfaire qu'une seule.
package gateway

default decision := "deny"

# --- Conditions communes ----------------------------------------------------

# Le jeton présenté a été émis pour l'agent authentifié et n'a pas expiré.
valid_identity if {
	input.token.sub == input.agent
	input.token.exp > time.now_ns() / 1000000000
}

# La description de l'outil correspond à l'empreinte enregistrée à l'approbation.
tool_trusted if input.tool_integrity == "ok"

base_ok if {
	valid_identity
	tool_trusted
}

has_scope(s) if s in input.token.scopes

# Contenu non fiable lu ET données privées consultées dans la même session :
# toute sortie vers l'extérieur devient une exfiltration potentielle.
exfiltration_risk if {
	input.context.untrusted_seen
	input.context.private_data_read
}

internal_recipient if endswith(input.params.to, "@boutique.bj")

# --- Commandes -------------------------------------------------------------

decision := "allow" if {
	base_ok
	input.tool == "orders.get"
	has_scope("orders:read")
}

# Un remboursement est irréversible : jamais automatique, plafonné.
decision := "escalate" if {
	base_ok
	input.tool == "orders.refund"
	has_scope("orders:refund")
	input.params.amount <= 50000
}

# --- Mémoire ----------------------------------------------------------------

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

# Après lecture de contenu non fiable, une écriture durable doit être validée.
decision := "escalate" if {
	base_ok
	input.tool == "memory.write"
	has_scope("memory:write")
	input.context.untrusted_seen
}

# --- Messagerie --------------------------------------------------------------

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

# --- Motifs de refus, pour le journal ----------------------------------------

reasons contains "identite_invalide" if not valid_identity

reasons contains "outil_modifie" if input.tool_integrity == "mismatch"

reasons contains "outil_inconnu" if input.tool_integrity == "unknown"

reasons contains "risque_exfiltration" if {
	input.tool == "mail.send"
	not internal_recipient
	exfiltration_risk
}

reasons contains "montant_hors_limite" if {
	input.tool == "orders.refund"
	input.params.amount > 50000
}

reasons contains "scope_manquant" if {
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
