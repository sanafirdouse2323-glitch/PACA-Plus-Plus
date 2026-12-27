package system.authz_test

import rego.v1
import data.system.authz as authz

mock_decode(token) := [{"typ": "at+jwt", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "paca-opa-client",
    "sub": "paca-opa-client@clients",
    "aud": "https://opa.example.org/",
    "scope": "opa.decide",
    "iat": 2050000000,
    "exp": 2050000300,
    "jti": "test-token-id",
}, "signature"] if {
    token == "valid-token"
}

mock_decode(token) := [{"typ": "at+jwt", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "unapproved-client",
    "sub": "unapproved-client@clients",
    "aud": "https://opa.example.org/",
    "scope": "opa.decide",
    "iat": 2050000000,
    "exp": 2050000300,
    "jti": "test-token-id",
}, "signature"] if {
    token == "wrong-client-token"
}

mock_decode(token) := [{"typ": "at+jwt", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "paca-opa-client",
    "sub": "paca-opa-client@clients",
    "aud": "https://opa.example.org/",
    "scope": "documents.write",
    "iat": 2050000000,
    "exp": 2050000300,
    "jti": "test-token-id",
}, "signature"] if {
    token == "wrong-scope-token"
}

mock_decode(token) := [{"typ": "application/at+jwt", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "paca-opa-client",
    "sub": "paca-opa-client@clients",
    "aud": ["https://opa.example.org/", "https://tenant.auth0.com/userinfo"],
    "scope": "opa.decide",
    "iat": 2050000000,
    "exp": 2050000300,
    "jti": "test-token-id",
}, "signature"] if {
    token == "multi-audience-token"
}

mock_decode(token) := [{"typ": "JWT", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "paca-opa-client",
    "sub": "paca-opa-client@clients",
    "aud": "https://opa.example.org/",
    "scope": "opa.decide",
    "iat": 2050000000,
    "exp": 2050000300,
    "jti": "test-token-id",
}, "signature"] if {
    token == "wrong-typ-token"
}

mock_decode(token) := [{"typ": "at+jwt", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "paca-opa-client",
    "sub": "other-subject@clients",
    "aud": "https://opa.example.org/",
    "scope": "opa.decide",
    "iat": 2050000000,
    "exp": 2050000300,
    "jti": "test-token-id",
}, "signature"] if {
    token == "wrong-subject-token"
}

mock_decode(token) := [{"typ": "at+jwt", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "paca-opa-client",
    "sub": "paca-opa-client@clients",
    "aud": "https://wrong.example.org/",
    "scope": "opa.decide",
    "iat": 2050000000,
    "exp": 2050000300,
    "jti": "test-token-id",
}, "signature"] if token == "wrong-audience-token"


mock_decode(token) := [{"typ": "at+jwt", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "paca-opa-client",
    "sub": "paca-opa-client@clients",
    "aud": "https://opa.example.org/",
    "scope": "opa.decide",
    "iat": 2050000000,
    "exp": 2050000300,
    "jti": "test-token-id",
}, "signature"] if token == "invalid-signature-token"

mock_decode(token) := [{"typ": "at+jwt", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "paca-opa-client",
    "sub": "paca-opa-client@clients",
    "aud": "https://opa.example.org/",
    "scope": "opa.decide",
    "iat": 2050000000,
    "exp": 2050000601,
    "jti": "long-lived-token-id",
}, "signature"] if token == "long-lived-token"

mock_decode(token) := [{"typ": "at+jwt", "alg": "RS256"}, {
    "iss": "https://wrong-issuer.example.org/",
    "client_id": "paca-opa-client",
    "sub": "paca-opa-client@clients",
    "aud": "https://opa.example.org/",
    "scope": "opa.decide",
    "iat": 2050000000,
    "exp": 2050000300,
    "jti": "wrong-issuer-token-id",
}, "signature"] if token == "wrong-issuer-token"

mock_decode(token) := [{"typ": "at+jwt", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "paca-opa-client",
    "sub": "paca-opa-client@clients",
    "aud": "https://opa.example.org/",
    "scope": "opa.decide",
    "iat": 2050000000,
    "exp": 2050000300,
    "jti": "future-nbf-token-id",
    "nbf": 2050000031,
}, "signature"] if token == "future-nbf-token"

mock_decode(token) := [{"typ": "at+jwt", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "paca-opa-client",
    "sub": "paca-opa-client@clients",
    "aud": "https://opa.example.org/",
    "scope": "opa.decide",
    "iat": 2050000000,
    "exp": 2050000300,
}, "signature"] if token == "missing-jti-token"

mock_decode(token) := [{"typ": "at+jwt", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "paca-opa-client",
    "sub": "paca-opa-client@clients",
    "aud": "https://opa.example.org/",
    "scope": "opa.decide",
    "iat": 2050000020,
    "exp": 2050000010,
    "jti": "reversed-lifetime-token-id",
}, "signature"] if token == "exp-before-iat-token"

# These tokens carry otherwise valid signed claims. A null cnf is malformed,
# not a reason to treat a proof-bound token as an ordinary bearer token.
mock_decode(token) := [header, object.union(claims, {"cnf": confirmation}), signature] if {
    token in {"dpop-bound-token", "mtls-bound-token", "null-cnf-token"}
    [header, claims, signature] := base_bound_fixture
    confirmation := {"dpop-bound-token": {"jkt": "test-thumbprint"},
                     "mtls-bound-token": {"x5t#S256": "test-cert-thumbprint"},
                     "null-cnf-token": null}[token]
}


# The OPA M2M gate must reject delegated actor claims just like the API gateway.
mock_decode(token) := [header, object.union(claims, extra), signature] if {
    token in {
        "delegated-act-token",
        "plain-actor-subject-token",
        "namespaced-actor-subject-token",
    }
    [header, claims, signature] := base_bound_fixture
    extra := {
        "delegated-act-token": {"act": {"sub": "delegated-actor"}},
        "plain-actor-subject-token": {"actor_subject": "delegated-actor"},
        "namespaced-actor-subject-token": {
            "https://claims.example/actor_subject": "delegated-actor"
        },
    }[token]
}

base_bound_fixture := [{"typ": "at+jwt", "alg": "RS256"}, {
    "iss": "https://identity.example.org/",
    "client_id": "paca-opa-client",
    "sub": "paca-opa-client@clients",
    "aud": "https://opa.example.org/",
    "scope": "opa.decide",
    "iat": 2050000000,
    "exp": 2050000300,
    "jti": "bound-token-id",
}, "signature"]

mock_verify(token, _) := true if {
    token in {
        "valid-token",
        "wrong-client-token",
        "wrong-scope-token",
        "wrong-audience-token",
        "multi-audience-token",
        "wrong-typ-token",
        "wrong-subject-token",
        "long-lived-token",
        "wrong-issuer-token",
        "future-nbf-token",
        "missing-jti-token",
        "exp-before-iat-token",
        "dpop-bound-token",
        "mtls-bound-token",
        "null-cnf-token",
        "delegated-act-token",
        "plain-actor-subject-token",
        "namespaced-actor-subject-token",
    }
}


authz_data := {
    "jwks": {"keys": []},
    "issuer": "https://identity.example.org/",
    "audience": "https://opa.example.org/",
    "client_id": "paca-opa-client",
    "required_scope": "opa.decide",
}

test_allows_only_valid_jwt_for_decision_endpoint if {
    authz.allow
        with input as {
            "identity": "valid-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

test_denies_wrong_client_even_with_valid_signature if {
    not authz.allow
        with input as {
            "identity": "wrong-client-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

test_denies_wrong_scope_even_with_valid_signature if {
    not authz.allow
        with input as {
            "identity": "wrong-scope-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

test_denies_wrong_method_and_path_by_default if {
    not authz.allow
        with input as {
            "identity": "valid-token",
            "method": "GET",
            "path": ["v1", "policies"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}



test_denies_wrong_audience_even_when_presented_as_bearer_token if {
    not authz.allow
        with input as {
            "identity": "wrong-audience-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

test_allows_auth0_multi_audience_rfc9068_token if {
    authz.allow
        with input as {
            "identity": "multi-audience-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

test_denies_non_access_token_typ if {
    not authz.allow
        with input as {
            "identity": "wrong-typ-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

test_denies_mismatched_m2m_subject if {
    not authz.allow
        with input as {
            "identity": "wrong-subject-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

mock_now_ns() := 2050000000000000000


test_denies_invalid_signature_even_with_valid_claims if {
    not authz.allow
        with input as {
            "identity": "invalid-signature-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

test_denies_token_lifetime_over_600_seconds if {
    not authz.allow
        with input as {
            "identity": "long-lived-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

test_denies_wrong_issuer_even_with_valid_signature if {
    not authz.allow
        with input as {
            "identity": "wrong-issuer-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

test_denies_token_before_not_before_time if {
    not authz.allow
        with input as {
            "identity": "future-nbf-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

test_denies_token_without_jti if {
    not authz.allow
        with input as {
            "identity": "missing-jti-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

test_denies_expiry_before_issue_time if {
    not authz.allow
        with input as {
            "identity": "exp-before-iat-token",
            "method": "POST",
            "path": ["v1", "data", "paca", "authz", "decision"],
        }
        with data.paca_opa_auth as authz_data
        with time.now_ns as mock_now_ns
        with io.jwt.decode as mock_decode
        with io.jwt.verify_rs256 as mock_verify
}

test_denies_sender_constrained_tokens_even_with_valid_signature if {
    every token in {"dpop-bound-token", "mtls-bound-token", "null-cnf-token"} {
        not authz.allow
            with input as {
                "identity": token,
                "method": "POST",
                "path": ["v1", "data", "paca", "authz", "decision"],
            }
            with data.paca_opa_auth as authz_data
            with time.now_ns as mock_now_ns
            with io.jwt.decode as mock_decode
            with io.jwt.verify_rs256 as mock_verify
    }
}

test_denies_delegated_actor_claims_even_with_valid_signature if {
    every token in {
        "delegated-act-token",
        "plain-actor-subject-token",
        "namespaced-actor-subject-token",
    } {
        not authz.allow
            with input as {
                "identity": token,
                "method": "POST",
                "path": ["v1", "data", "paca", "authz", "decision"],
            }
            with data.paca_opa_auth as authz_data
            with time.now_ns as mock_now_ns
            with io.jwt.decode as mock_decode
            with io.jwt.verify_rs256 as mock_verify
    }
}

test_mtls_allows_only_exact_gateway_identity_on_decision_post if {
    authz.allow with input as {"identity": "CN=paca-api", "method": "POST", "path": ["v1", "data", "paca", "authz", "decision"]} with data.paca_opa_auth as {"mode": "mtls"}
}

test_mtls_rejects_wrong_identity_and_path if {
    every request in [
        {"identity": "CN=other-service", "method": "POST", "path": ["v1", "data", "paca", "authz", "decision"]},
        {"identity": "CN=paca-api", "method": "GET", "path": ["v1", "data", "paca", "authz", "decision"]},
        {"identity": "CN=paca-api", "method": "POST", "path": ["v1", "query"]},
        {"identity": "valid-token", "method": "POST", "path": ["v1", "data", "paca", "authz", "decision"]},
        {"method": "POST", "path": ["v1", "data", "paca", "authz", "decision"]},
    ] {
        not authz.allow with input as request with data.paca_opa_auth as {"mode": "mtls"}
    }
}
