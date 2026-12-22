-- name: CreateJoinRule :one
INSERT INTO org_join_rules (provider, match_value, organization_id, role)
VALUES (?, ?, ?, ?)
RETURNING *;

-- name: GetJoinRule :one
SELECT * FROM org_join_rules WHERE provider = ? AND match_value = ?;

-- name: ListJoinRulesByOrganization :many
SELECT * FROM org_join_rules WHERE organization_id = ? ORDER BY created_at;

-- name: DeleteJoinRule :execrows
DELETE FROM org_join_rules
WHERE organization_id = ? AND provider = ? AND match_value = ?;
