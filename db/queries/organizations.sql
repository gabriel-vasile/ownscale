-- name: CreateOrganization :one
INSERT INTO organizations (id, subdomain, tailnet_label)
VALUES (?, ?, ?)
RETURNING *;

-- name: GetOrganizationBySubdomain :one
SELECT * FROM organizations WHERE subdomain = ?;

-- name: GetOrganization :one
SELECT * FROM organizations WHERE id = ?;

-- name: ListOrganizations :many
SELECT * FROM organizations ORDER BY subdomain;

-- name: ListSubdomains :many
SELECT subdomain FROM organizations ORDER BY subdomain;

-- name: DeleteOrganization :exec
DELETE FROM organizations WHERE id = ?;

-- name: CountOrganizations :one
SELECT COUNT(*) FROM organizations;

-- name: RenameOrganization :execrows
UPDATE organizations
SET subdomain = sqlc.arg(new_subdomain), subdomain_changes = subdomain_changes + 1
WHERE id = sqlc.arg(id) AND subdomain = sqlc.arg(old_subdomain) AND subdomain_changes < sqlc.arg(max_changes);
