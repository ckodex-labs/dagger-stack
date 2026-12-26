# HashiCorp Vault OIDC Identity Provider configuration (RFC 8615 .well-known)
# Uses ECDSA P-384 (ES384) transitional OIDC signing key (zero ES256 / P-256 / Ed25519)
# with 24h key rotation and 48h verification TTL overlap for air-gap resilience.

resource "vault_identity_oidc_key" "enclave_es384" {
  name             = "enclave-cnsa2-es384"
  algorithm        = "ES384"
  rotation_period  = 86400   # 24h
  verification_ttl = 172800  # 48h overlap window
}

resource "vault_identity_oidc_provider" "main" {
  name          = "main"
  issuer        = "https://vault.internal.corp:8200"
  https_enabled = true
  allowed_client_ids = [
    "dagger-lb",
    "private-fulcio",
    "harbor-oci",
  ]
}
