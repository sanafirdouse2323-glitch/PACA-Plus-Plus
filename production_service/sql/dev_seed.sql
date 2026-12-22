-- DEVELOPMENT ONLY. Do not apply this file in production.
-- Tool rows must explicitly bind attributes.tool_name to a registered handler.
-- Existing unbound rows need administrator review; this seed does not update them.
INSERT INTO protected_resources
    (tenant_id, resource_id, owner_id, kind, status, attributes)
VALUES
    ('demo-tenant', 'demo-document', 'demo-user', 'document', 'active', '{}'::jsonb),
    ('demo-tenant', 'demo-file', 'demo-user', 'file', 'active',
     '{"relative_path":"report.txt"}'::jsonb),
    ('demo-tenant', 'demo-tool', 'demo-user', 'tool', 'active', '{"tool_name":"text.word_count"}'::jsonb)
ON CONFLICT (tenant_id, resource_id) DO NOTHING;
