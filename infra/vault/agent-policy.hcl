# HashiCorp Vault Policy — Scoped ephemeral secrets per run_id & tool
# No static secrets in agent prompts or environment variables.

path "secret/data/aegismas/runs/{{identity.entity.metadata.run_id}}/*" {
  capabilities = ["read"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}

# Deny access to global/admin secret paths
path "secret/data/aegismas/admin/*" {
  capabilities = ["deny"]
}
