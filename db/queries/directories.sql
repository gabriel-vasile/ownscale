-- name: SetDirectoryToken :exec
-- A replaced token keeps the domain, as policies name groups with it.
INSERT INTO directory_connections (organization_id, provider, token_hash, domain)
VALUES (?, ?, ?, ?)
ON CONFLICT(organization_id) DO UPDATE SET provider = excluded.provider, token_hash = excluded.token_hash;

-- name: GetDirectoryConnection :one
SELECT * FROM directory_connections WHERE organization_id = ?;

-- name: GetDirectoryConnectionByToken :one
SELECT * FROM directory_connections WHERE token_hash = ? AND token_hash != '';

-- name: TouchDirectoryConnection :exec
UPDATE directory_connections SET last_sync_at = CURRENT_TIMESTAMP
WHERE organization_id = ? AND (last_sync_at IS NULL OR last_sync_at < datetime('now', '-1 minute'));

-- name: DeleteDirectoryConnection :exec
DELETE FROM directory_connections WHERE organization_id = ?;

-- name: ReleaseDirectoryUsers :exec
-- Makes the directory's suspensions an admin's, so that people who left stay
-- suspended without the directory.
UPDATE users
SET suspended_by_admin = suspended, directory_user_name = '', directory_inactive = 0, updated_at = CURRENT_TIMESTAMP
WHERE organization_id = ? AND (directory_user_name != '' OR directory_inactive != 0);

-- name: CreateDirectoryUser :one
-- Leaves last_login_at empty until the person signs in.
INSERT INTO users (id, organization_id, role, provider, provider_user_id, email, name, headscale_user_id, directory_user_name, directory_inactive)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: GetDirectoryUser :one
SELECT * FROM users WHERE organization_id = ? AND id = ? AND directory_user_name != '';

-- name: GetDirectoryUserByUserName :one
SELECT * FROM users
WHERE organization_id = ? AND directory_user_name = ? COLLATE NOCASE AND directory_user_name != '';

-- name: ListDirectoryUsers :many
SELECT * FROM users WHERE organization_id = ? AND directory_user_name != ''
ORDER BY created_at, id LIMIT ? OFFSET ?;

-- name: CountDirectoryUsers :one
SELECT COUNT(*) FROM users WHERE organization_id = ? AND directory_user_name != '';

-- name: UpdateDirectoryUser :exec
-- The directory vouches for its active people, so they need no approval.
UPDATE users
SET directory_user_name = sqlc.arg(user_name),
    directory_inactive = sqlc.arg(inactive),
    pending_approval = CASE WHEN sqlc.arg(inactive) != 0 THEN pending_approval ELSE 0 END,
    updated_at = CURRENT_TIMESTAMP
WHERE id = sqlc.arg(id);

-- name: ForgetDirectoryUser :exec
-- They stay suspended.
UPDATE users SET directory_user_name = '', updated_at = CURRENT_TIMESTAMP WHERE id = ?;

-- name: ListMembersOutsideDirectory :many
-- Lists members the directory can't suspend because it doesn't list them.
SELECT * FROM users
WHERE organization_id = ? AND suspended = 0 AND directory_user_name = ''
ORDER BY created_at;

-- name: DeleteUserWithoutLogin :execrows
DELETE FROM users WHERE id = ? AND last_login_at IS NULL;

-- name: CreateDirectoryGroup :one
INSERT INTO directory_groups (id, organization_id, name, display_name, external_id)
VALUES (?, ?, ?, ?, ?)
RETURNING *;

-- name: GetDirectoryGroup :one
SELECT * FROM directory_groups WHERE organization_id = ? AND id = ?;

-- name: GetDirectoryGroupByName :one
SELECT * FROM directory_groups WHERE organization_id = ? AND name = ?;

-- name: ListDirectoryGroupsByExternalID :many
SELECT * FROM directory_groups
WHERE organization_id = ? AND external_id = ? AND external_id != ''
ORDER BY created_at, id;

-- name: ListDirectoryGroups :many
SELECT * FROM directory_groups WHERE organization_id = ?
ORDER BY created_at, id LIMIT ? OFFSET ?;

-- name: CountDirectoryGroups :one
SELECT COUNT(*) FROM directory_groups WHERE organization_id = ?;

-- name: UpdateDirectoryGroup :one
UPDATE directory_groups
SET name = ?, display_name = ?, external_id = ?, updated_at = CURRENT_TIMESTAMP
WHERE id = ?
RETURNING *;

-- name: DeleteDirectoryGroup :execrows
DELETE FROM directory_groups WHERE organization_id = ? AND id = ?;

-- name: DeleteDirectoryGroups :exec
DELETE FROM directory_groups WHERE organization_id = ?;

-- name: ListDirectoryGroupMembers :many
SELECT user_id FROM directory_group_members WHERE group_id = ? ORDER BY user_id;

-- name: AddDirectoryGroupMember :execrows
-- Affects no row only if the user isn't in the organization's directory.
INSERT INTO directory_group_members (group_id, user_id)
SELECT sqlc.arg(group_id), u.id FROM users u
WHERE u.id = sqlc.arg(user_id) AND u.organization_id = sqlc.arg(organization_id) AND u.directory_user_name != ''
ON CONFLICT(group_id, user_id) DO UPDATE SET user_id = excluded.user_id;

-- name: RemoveDirectoryGroupMember :exec
DELETE FROM directory_group_members WHERE group_id = ? AND user_id = ?;

-- name: ClearDirectoryGroup :exec
DELETE FROM directory_group_members WHERE group_id = ?;

-- name: LeaveDirectoryGroups :exec
DELETE FROM directory_group_members WHERE user_id = ?;

-- name: ListDirectoryGroupSizes :many
SELECT g.name, c.domain, COUNT(m.user_id) AS members
FROM directory_groups g
JOIN directory_connections c ON c.organization_id = g.organization_id
LEFT JOIN directory_group_members m ON m.group_id = g.id
WHERE g.organization_id = ?
GROUP BY g.id
ORDER BY g.name;

-- name: ListPolicyGroupMembers :many
-- Suspended members stay in their groups, but the policy leaves them out.
-- An empty group has one row without a user.
SELECT g.name, c.domain, u.id AS user_id
FROM directory_groups g
JOIN directory_connections c ON c.organization_id = g.organization_id
LEFT JOIN directory_group_members m ON m.group_id = g.id
LEFT JOIN users u ON u.id = m.user_id AND u.suspended = 0
WHERE g.organization_id = ?
ORDER BY g.name, u.id;
