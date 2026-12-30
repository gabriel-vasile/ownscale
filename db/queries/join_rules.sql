-- name: CreateJoinRule :one
-- Returns no rows if the domain or the tenant has a rule already.
INSERT INTO org_join_rules (provider, match_value, tenant_id, organization_id, role)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT DO NOTHING
RETURNING *;

-- name: MatchJoinRule :one
-- The rule that lets in a login from the given company.
SELECT * FROM org_join_rules
WHERE provider = sqlc.arg(provider) AND (
    (tenant_id = '' AND match_value = sqlc.arg(domain))
    OR (tenant_id != '' AND tenant_id = sqlc.arg(tenant_id))
);

-- name: ListJoinRulesByOrganization :many
SELECT * FROM org_join_rules WHERE organization_id = ? ORDER BY created_at;

-- name: DeleteJoinRule :execrows
DELETE FROM org_join_rules
WHERE organization_id = ? AND provider = ? AND match_value = ?;
