-- name: CreateUser :one
INSERT INTO users (id, organization_id, role, provider, provider_user_id, email, name, avatar_url, email_verified, headscale_user_id, join_key, company_name, pending_approval)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: GetUserByProvider :one
SELECT * FROM users WHERE provider = ? AND provider_user_id = ?;

-- name: CountOrgProviderEmail :one
SELECT COUNT(*) FROM users
WHERE organization_id = ? AND provider = ? AND email = ?;

-- name: GetUserByID :one
SELECT * FROM users WHERE id = ?;

-- name: DeleteUser :exec
DELETE FROM users WHERE id = ?;

-- name: UpdateUserProfile :exec
UPDATE users SET email = ?, name = ?, avatar_url = ?, email_verified = ?, join_key = ?, company_name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?;

-- name: TouchUserLastLogin :exec
UPDATE users SET last_login_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?;

-- name: ListUsersByOrganization :many
SELECT * FROM users WHERE organization_id = ? ORDER BY created_at;

-- name: GetOrganizationOwner :one
SELECT * FROM users WHERE organization_id = ? AND role = 'owner';

-- name: UpdateUserRole :exec
UPDATE users SET role = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?;

-- name: ListUsersWithOrganization :many
SELECT users.*, organizations.subdomain AS org_subdomain
FROM users
LEFT JOIN organizations ON users.organization_id = organizations.id
ORDER BY organizations.subdomain, users.email;

-- name: CountOrgUsers :one
SELECT COUNT(*) FROM users WHERE organization_id = ?;

-- name: UpdateUserUpstreamGroups :exec
UPDATE users SET upstream_groups = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?;

-- name: ApproveUser :exec
UPDATE users SET pending_approval = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?;

-- name: SetUserSuspended :execrows
-- Restoring also clears the directory's suspension, for people it no longer lists.
UPDATE users
SET suspended_by_admin = sqlc.arg(suspended),
    suspended_by_directory = CASE WHEN sqlc.arg(suspended) != 0 THEN suspended_by_directory ELSE 0 END,
    updated_at = CURRENT_TIMESTAMP
WHERE id = sqlc.arg(id) AND role != 'owner';
