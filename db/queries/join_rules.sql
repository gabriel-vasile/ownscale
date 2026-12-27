-- name: CreateJoinRule :one
INSERT INTO org_join_rules (provider, match_value, company_name, organization_id, role)
VALUES (?, ?, ?, ?, ?)
RETURNING *;

-- name: GetJoinRule :one
SELECT * FROM org_join_rules WHERE provider = ? AND match_value = ?;

-- name: ListJoinRulesByOrganization :many
SELECT * FROM org_join_rules WHERE organization_id = ? ORDER BY created_at;

-- name: DeleteJoinRulesExceptDomain :exec
DELETE FROM org_join_rules
WHERE organization_id = ? AND match_value != ?;

-- name: DeleteJoinRule :execrows
DELETE FROM org_join_rules
WHERE organization_id = ? AND provider = ? AND match_value = ?;

-- name: RenameJoinRuleCompany :exec
UPDATE org_join_rules SET company_name = ? WHERE provider = ? AND match_value = ?;
