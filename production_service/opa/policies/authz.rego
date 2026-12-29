package paca.authz

import rego.v1

# Make the decision shape stable for allow, explicit non-match and health probes.
# OPAClient deliberately rejects results without this policy revision.
default allowed := false
default reason := "default_deny"

# A workload policy is loaded by the gateway from the tenant-scoped,
# independently reviewed registry. Its definition is part of the permit-bound
# trusted context. Unassigned legacy workloads retain the existing OPA rules
# only while enterprise-policy enforcement is not enabled at the gateway.
enterprise_policy := object.get(input, "enterprise_policy", null)

enterprise_policy_allows if enterprise_policy == null
enterprise_policy_allows if {
  input.action in enterprise_policy.definition.allowed_actions
}

# Department and data-scope tags are trusted resource attributes loaded from PostgreSQL.
# Untagged resources keep existing behavior. Tagged resources fail closed unless the
# approved OIDC workload registry context matches every required boundary.
resource_department_allowed if {
  attributes := object.get(input.resource, "attributes", {})
  department_id := object.get(attributes, "department_id", null)
  department_id == null
}
resource_department_allowed if {
  attributes := object.get(input.resource, "attributes", {})
  department_id := object.get(attributes, "department_id", null)
  department_id != null
  is_string(department_id)
  department_id != ""
  workload := object.get(input, "workload", {})
  is_object(workload)
  workload_department := object.get(workload, "department_id", null)
  is_string(workload_department)
  workload_department == department_id
}

resource_data_scopes_allowed if {
  attributes := object.get(input.resource, "attributes", {})
  required_scopes := object.get(attributes, "data_scopes", [])
  required_scopes == []
}
resource_data_scopes_allowed if {
  attributes := object.get(input.resource, "attributes", {})
  required_scopes := object.get(attributes, "data_scopes", [])
  is_array(required_scopes)
  count(required_scopes) > 0
  workload := object.get(input, "workload", {})
  is_object(workload)
  workload_scopes := object.get(workload, "data_scopes", null)
  is_array(workload_scopes)
  every required_scope in required_scopes {
    is_string(required_scope)
    required_scope != ""
    required_scope in workload_scopes
  }
}

resource_boundary_allowed if {
  resource_department_allowed
  resource_data_scopes_allowed
}

owner_or_admin if input.principal.id == input.resource.owner_id
owner_or_admin if "admin" in input.principal.roles

document_read_allowed if {
  input.action == "document.read"
  input.resource.kind == "document"
  input.resource.status == "active"
  input.principal.tenant_id == input.resource.tenant_id
  "document:read" in input.principal.scopes
  owner_or_admin
  resource_boundary_allowed
}

invoice_classification_allowed if {
  input.action == "invoice.classify"
  input.arguments == {}
  input.resource.id == "invoice-features-v1"
  input.resource.kind == "document"
  input.resource.status == "active"
  input.principal.tenant_id == input.resource.tenant_id
  "invoice:classify" in input.principal.scopes
  "document:read" in input.principal.scopes
  input.workload.status == "approved"
  input.workload.provider == "synthetic"
  input.workload.model == "invoice-fixture-v1"
  input.workload.environment == "demo"
  input.resource.attributes.department_id == input.workload.department_id
  count(input.resource.attributes.data_scopes) > 0
  enterprise_policy.definition_digest == "2849c028c6d2a40b4def4638279d062948fe2565472a3cdf75d476a59fabd0da"
  enterprise_policy_allows
  owner_or_admin
  resource_boundary_allowed
}

allowed if invoice_classification_allowed
reason := "invoice_classification_allowed" if invoice_classification_allowed

document_update_allowed if {
  input.action == "document.update"
  input.resource.kind == "document"
  input.resource.status == "active"
  input.principal.tenant_id == input.resource.tenant_id
  "document:write" in input.principal.scopes
  owner_or_admin
  resource_boundary_allowed
}

file_read_allowed if {
  input.action == "file.read"
  input.resource.status == "active"
  input.resource.tenant_id == input.principal.tenant_id
  input.resource.kind == "file"
  "file:read" in input.principal.scopes
  owner_or_admin
  resource_boundary_allowed
}

file_create_allowed if {
  input.action == "file.create"
  input.resource.status == "active"
  input.resource.tenant_id == input.principal.tenant_id
  input.resource.kind == "file"
  "file:create" in input.principal.scopes
  owner_or_admin
  resource_boundary_allowed
}

registered_tool_allowed if {
  input.action == "tool.invoke"
  input.resource.status == "active"
  input.resource.kind == "tool"
  input.resource.tenant_id == input.principal.tenant_id
  "tool:invoke" in input.principal.scopes
  tool_name := input.arguments.name
  tool_name in input.principal.tools
  resource_boundary_allowed
}

allowed if {
  document_read_allowed; enterprise_policy_allows
}
allowed if {
  document_update_allowed; enterprise_policy_allows
}
allowed if {
  file_read_allowed; enterprise_policy_allows
}
allowed if {
  file_create_allowed; enterprise_policy_allows
}
allowed if {
  registered_tool_allowed; enterprise_policy_allows
}

reason := "document_read_allowed" if {
  document_read_allowed
  enterprise_policy_allows
}
reason := "document_update_allowed" if {
  document_update_allowed
  enterprise_policy_allows
}
reason := "file_read_allowed" if {
  file_read_allowed
  enterprise_policy_allows
}
reason := "file_create_allowed" if {
  file_create_allowed
  enterprise_policy_allows
}
reason := "registered_tool_allowed" if {
  registered_tool_allowed
  enterprise_policy_allows
}
reason := "enterprise_policy_action_denied" if {
  enterprise_policy != null
  not enterprise_policy_allows
}

# Only the gateway's authenticated reporting route constructs this context.
governance_export_allowed if {
  input.action == "governance.report.export"
  input.channel == "governance"
  enterprise_policy == null
  input.resource.kind == "governance_report"
  input.resource.status == "active"
  is_string(input.principal.id)
  input.principal.id != ""
  is_string(input.principal.tenant_id)
  input.principal.tenant_id != ""
  input.resource.tenant_id == input.principal.tenant_id
  is_array(input.principal.roles)
  some role in input.principal.roles
  role in {"auditor", "security", "admin"}
  input.arguments.format in {"json", "csv"}
  is_number(input.arguments.limit)
  input.arguments.limit == round(input.arguments.limit)
  input.arguments.limit >= 1
  input.arguments.limit <= 250
}

allowed if governance_export_allowed
reason := "governance_export_allowed" if governance_export_allowed

decision := {
  "allow": allowed,
  "reason": reason,
  "policy_revision": data.paca.meta.revision,
}
