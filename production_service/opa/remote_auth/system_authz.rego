package system.authz

import rego.v1

# OPA's administrative API authorization hook. Default-deny every API request.
# input.identity is populated by OPA's selected authentication handler.
default allow := false

verified_claims := claims if {
    is_string(input.identity)
    [header, claims, _] := io.jwt.decode(input.identity)
    # Verify the RS256 signature against the configured public JWKS before
    # trusting any decoded claim. Enforce RFC 9068 claims explicitly below.
    io.jwt.verify_rs256(input.identity, json.marshal(data.paca_opa_auth.jwks))
    header.alg == "RS256"
    is_string(header.typ)
    lower(header.typ) in {"at+jwt", "application/at+jwt"}
    # OPA uses bearer authentication only. Do not downgrade proof-bound tokens.
    not "cnf" in object.keys(claims)
    # OPA must enforce the same direct-bearer profile as the API gateway.
    # Token-exchange actor declarations are unsupported until actor roles,
    # revocation and permit binding are enforced at this boundary too.
    not "act" in object.keys(claims)
    not "actor_subject" in object.keys(claims)
    not has_namespaced_actor_subject(claims)
    claims.iss == data.paca_opa_auth.issuer
    is_string(claims.jti)
    claims.jti != ""
    now := time.now_ns() / 1000000000
    is_number(claims.iat)
    claims.iat <= now + 30
    is_number(claims.exp)
    claims.exp > now
    claims.exp > claims.iat
    claims.exp - claims.iat <= 600
    not_before_valid(claims)
}


has_namespaced_actor_subject(claims) if {
    some claim_name in object.keys(claims)
    endswith(claim_name, "/actor_subject")
}

not_before_valid(claims) if {
    object.get(claims, "nbf", null) == null
}

not_before_valid(claims) if {
    is_number(claims.nbf)
    claims.nbf <= ((time.now_ns() / 1000000000) + 30)
}

# Check the claim explicitly so Auth0 tokens with multiple recipients work.
audience_matches(claims) if {
    claims.aud == data.paca_opa_auth.audience
}

audience_matches(claims) if {
    is_array(claims.aud)
    data.paca_opa_auth.audience in claims.aud
}

allow if {
    object.get(data.paca_opa_auth, "mode", "token") == "token"
    input.method == "POST"
    input.path == ["v1", "data", "paca", "authz", "decision"]
    claims := verified_claims
    audience_matches(claims)
    claims.client_id == data.paca_opa_auth.client_id
    claims.sub == sprintf("%s@clients", [data.paca_opa_auth.client_id])
    is_string(claims.scope)
    data.paca_opa_auth.required_scope in split(claims.scope, " ")
}

# Certificate identities are supplied by the TLS handshake, never request JSON.
# The client CA must be dedicated to this gateway/environment.
allow if {
    data.paca_opa_auth.mode == "mtls"
    input.identity == "CN=paca-api"
    input.method == "POST"
    input.path == ["v1", "data", "paca", "authz", "decision"]
}
