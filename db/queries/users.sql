-- name: CreateUser :one
-- Creates the account of somebody signing in, see CreateDirectoryUser for others.
INSERT INTO users (id, organization_id, role, provider, provider_user_id, email, name, avatar_url, email_verified, headscale_user_id, join_key, tenant_id, pending_approval, last_login_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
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
UPDATE users SET email = ?, name = ?, avatar_url = ?, email_verified = ?, join_key = ?, tenant_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?;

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

-- name: ApproveUser :exec
UPDATE users SET pending_approval = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?;

-- name: SetUserSuspended :execrows
-- A directory that deleted them no longer reports on them, so an admin decides.
UPDATE users
SET suspended_by_admin = sqlc.arg(suspended),
    directory_inactive = (directory_inactive AND directory_user_name != ''),
    updated_at = CURRENT_TIMESTAMP
WHERE id = sqlc.arg(id) AND role != 'owner';
