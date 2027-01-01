-- name: CreateOrganization :one
INSERT INTO organizations (id, subdomain, tailnet_label, data_dir)
VALUES (sqlc.arg(id), sqlc.arg(subdomain), sqlc.arg(tailnet_label), sqlc.arg(id))
RETURNING *;

-- name: GetOrganizationBySubdomain :one
SELECT * FROM organizations WHERE subdomain = ?;

-- name: GetOrganization :one
SELECT * FROM organizations WHERE id = ?;

-- name: ListOrganizations :many
SELECT * FROM organizations ORDER BY subdomain;

-- name: DeleteOrganization :exec
DELETE FROM organizations WHERE id = ?;

-- name: CountOrganizations :one
SELECT COUNT(*) FROM organizations;

-- name: RenameOrganization :execrows
UPDATE organizations
SET subdomain = sqlc.arg(new_subdomain), subdomain_changes = subdomain_changes + 1
WHERE id = sqlc.arg(id) AND subdomain_changes < sqlc.arg(max_changes);

-- name: SetOrganizationDataDir :exec
UPDATE organizations SET data_dir = sqlc.arg(data_dir) WHERE id = sqlc.arg(id);
