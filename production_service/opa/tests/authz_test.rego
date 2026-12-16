package paca.authz_test

import rego.v1
import data.paca.authz

test_default_deny_for_unknown_action_includes_revision if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": [], "tools": []},
    "action": "dangerous.exec",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice",
                 "kind": "document", "status": "active", "attributes": {}},
    "arguments": {},
  }
  result.allow == false
  result.reason == "default_deny"
  result.policy_revision == data.paca.meta.revision
}

test_owner_can_read_active_document_with_scope if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": ["document:read"], "tools": []},
    "action": "document.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice",
                 "kind": "document", "status": "active", "attributes": {}},
    "arguments": {},
  }
  result.allow == true
  result.reason == "document_read_allowed"
  result.policy_revision == data.paca.meta.revision
}

test_cross_tenant_is_denied_with_revision if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": ["admin"],
                  "scopes": ["document:read"], "tools": []},
    "action": "document.read",
    "resource": {"id": "r2", "tenant_id": "t2", "owner_id": "alice",
                 "kind": "document", "status": "active", "attributes": {}},
    "arguments": {},
  }
  result.allow == false
  result.reason == "default_deny"
  result.policy_revision == data.paca.meta.revision
}

test_inactive_document_is_denied if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": ["admin"],
                  "scopes": ["document:read"], "tools": []},
    "action": "document.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice",
                 "kind": "document", "status": "inactive", "attributes": {}},
    "arguments": {},
  }
  result.allow == false
  result.reason == "default_deny"
  result.policy_revision == data.paca.meta.revision
}

test_tool_requires_verified_tool_allowlist if {
  allowed := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [],
                  "scopes": ["tool:invoke"], "tools": ["text.word_count"]},
    "action": "tool.invoke",
    "resource": {"id": "tool1", "tenant_id": "t1", "owner_id": "alice",
                 "kind": "tool", "status": "active", "attributes": {}},
    "arguments": {"name": "text.word_count", "input": {"text": "one two"}},
  }
  denied := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [],
                  "scopes": ["tool:invoke"], "tools": ["text.word_count"]},
    "action": "tool.invoke",
    "resource": {"id": "tool1", "tenant_id": "t1", "owner_id": "alice",
                 "kind": "tool", "status": "active", "attributes": {}},
    "arguments": {"name": "shell.run", "input": {"cmd": "bad"}},
  }
  allowed.allow == true
  allowed.policy_revision == data.paca.meta.revision
  denied.allow == false
  denied.reason == "default_deny"
  denied.policy_revision == data.paca.meta.revision
}


test_registered_workload_can_access_matching_department_and_data_scope if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": ["file:read"], "tools": []},
    "action": "file.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice", "kind": "file", "status": "active",
                 "attributes": {"department_id": "fraud", "data_scopes": ["fraud-records"]}},
    "workload": {"department_id": "fraud", "data_scopes": ["fraud-records"]},
    "arguments": {},
  }
  result.allow == true
  result.reason == "file_read_allowed"
}

test_registered_workload_cannot_cross_department_boundary if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": ["file:read"], "tools": []},
    "action": "file.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice", "kind": "file", "status": "active",
                 "attributes": {"department_id": "fraud", "data_scopes": ["fraud-records"]}},
    "workload": {"department_id": "support", "data_scopes": ["fraud-records"]},
    "arguments": {},
  }
  result.allow == false
  result.reason == "default_deny"
}

test_registered_workload_must_have_every_required_data_scope if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": ["file:read"], "tools": []},
    "action": "file.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice", "kind": "file", "status": "active",
                 "attributes": {"department_id": "support", "data_scopes": ["support-records", "payroll"]}},
    "workload": {"department_id": "support", "data_scopes": ["support-records"]},
    "arguments": {},
  }
  result.allow == false
  result.reason == "default_deny"
}

test_tagged_resource_denies_when_registry_context_is_missing if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": ["file:read"], "tools": []},
    "action": "file.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice", "kind": "file", "status": "active",
                 "attributes": {"department_id": "support", "data_scopes": ["support-records"]}},
    "arguments": {},
  }
  result.allow == false
  result.reason == "default_deny"
}

test_untagged_resource_retains_legacy_owner_access_without_workload_context if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": ["file:read"], "tools": []},
    "action": "file.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice", "kind": "file",
                 "status": "active", "attributes": {}},
    "arguments": {},
  }
  result.allow == true
  result.reason == "file_read_allowed"
}

test_tagged_department_denies_missing_or_empty_workload_department if {
  missing := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": ["file:read"], "tools": []},
    "action": "file.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice", "kind": "file", "status": "active",
                 "attributes": {"department_id": "support"}},
    "arguments": {},
  }
  empty := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": ["file:read"], "tools": []},
    "action": "file.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice", "kind": "file", "status": "active",
                 "attributes": {"department_id": "support"}},
    "workload": {"department_id": "", "data_scopes": ["support-records"]},
    "arguments": {},
  }
  missing.allow == false
  empty.allow == false
  missing.reason == "default_deny"
  empty.reason == "default_deny"
}

test_malformed_trusted_scope_metadata_fails_closed if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": ["file:read"], "tools": []},
    "action": "file.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice", "kind": "file", "status": "active",
                 "attributes": {"department_id": "support", "data_scopes": "support-records"}},
    "workload": {"department_id": "support", "data_scopes": ["support-records"]},
    "arguments": {},
  }
  result.allow == false
  result.reason == "default_deny"
}

test_malformed_workload_scopes_fail_closed_for_tagged_resource if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": ["file:read"], "tools": []},
    "action": "file.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice", "kind": "file", "status": "active",
                 "attributes": {"department_id": "support", "data_scopes": ["support-records"]}},
    "workload": {"department_id": "support", "data_scopes": "support-records"},
    "arguments": {},
  }
  result.allow == false
  result.reason == "default_deny"
}

test_active_enterprise_policy_restricts_action_allowlist if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": ["document:read"], "tools": []},
    "action": "document.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice",
                 "kind": "document", "status": "active", "attributes": {}},
    "arguments": {},
    "enterprise_policy": {
      "policy_id": "policy-1",
      "version_number": 2,
      "definition_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "definition": {
        "schema_version": 1,
        "allowed_actions": ["file.read"],
        "data_protection": [],
      },
    },
  }
  result.allow == false
  result.reason == "enterprise_policy_action_denied"
  result.policy_revision == data.paca.meta.revision
}

test_active_enterprise_policy_allows_listed_action if {
  result := authz.decision with input as {
    "principal": {"id": "alice", "tenant_id": "t1", "roles": [], "scopes": ["document:read"], "tools": []},
    "action": "document.read",
    "resource": {"id": "r1", "tenant_id": "t1", "owner_id": "alice",
                 "kind": "document", "status": "active", "attributes": {}},
    "arguments": {},
    "enterprise_policy": {
      "policy_id": "policy-1",
      "version_number": 2,
      "definition_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "definition": {
        "schema_version": 1,
        "allowed_actions": ["document.read"],
        "data_protection": [],
      },
    },
  }
  result.allow == true
  result.reason == "document_read_allowed"
  result.policy_revision == data.paca.meta.revision
}

export_request := {
  "channel": "governance", "action": "governance.report.export",
  "principal": {"id": "reader", "tenant_id": "one", "roles": ["auditor"]},
  "resource": {"kind": "governance_report", "tenant_id": "one", "status": "active"},
  "arguments": {"format": "json", "limit": 100},
}

test_governance_export_allowed if {
  authz.decision.allow with input as export_request
}

test_governance_export_denials if {
  every bad in [
    {"resource": object.union(export_request.resource, {"tenant_id": "two"})},
    {"principal": object.union(export_request.principal, {"roles": ["viewer"]})},
    {"channel": "execution"},
    {"arguments": {"format": "xml", "limit": 10}},
    {"arguments": {"format": "csv", "limit": 251}},
  ] {
    result := authz.decision with input as object.union(export_request, bad)
    result.allow == false
  }
}
