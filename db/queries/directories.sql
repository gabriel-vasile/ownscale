-- name: SetDirectoryToken :exec
INSERT INTO directory_connections (organization_id, provider, token_hash)
VALUES (?, ?, ?)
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

-- name: KeepDirectorySuspensions :exec
-- Makes the directory's suspensions an admin's, so that people who left stay
-- suspended without the directory.
UPDATE users SET suspended_by_admin = 1, suspended_by_directory = 0
WHERE organization_id = ? AND suspended_by_directory != 0;

-- name: CreateDirectoryUser :one
INSERT INTO directory_users (id, organization_id, directory_id, user_name, email, display_name, given_name, family_name, active)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: GetDirectoryUser :one
SELECT * FROM directory_users WHERE organization_id = ? AND id = ? AND deleted = 0;

-- name: GetDirectoryUserByDirectoryID :one
SELECT * FROM directory_users WHERE organization_id = ? AND directory_id = ? AND directory_id != '';

-- name: GetDirectoryUserByUserName :one
SELECT * FROM directory_users WHERE organization_id = ? AND user_name = ? COLLATE NOCASE AND deleted = 0;

-- name: ListDirectoryUsers :many
SELECT * FROM directory_users WHERE organization_id = ? AND deleted = 0
ORDER BY created_at, id LIMIT ? OFFSET ?;

-- name: ListDirectoryUsersByEmail :many
SELECT * FROM directory_users WHERE organization_id = ? AND email = ? COLLATE NOCASE AND deleted = 0
ORDER BY created_at, id;

-- name: CountDirectoryUsers :one
SELECT COUNT(*) FROM directory_users WHERE organization_id = ? AND deleted = 0;

-- name: UpdateDirectoryUser :one
UPDATE directory_users
SET directory_id = ?, user_name = ?, email = ?, display_name = ?, given_name = ?, family_name = ?, active = ?, updated_at = CURRENT_TIMESTAMP
WHERE organization_id = ? AND id = ?
RETURNING *;

-- name: MarkDirectoryUserDeleted :exec
UPDATE directory_users SET active = 0, deleted = 1, updated_at = CURRENT_TIMESTAMP
WHERE organization_id = ? AND id = ?;

-- name: ForgetDeletedDirectoryUser :exec
DELETE FROM directory_users WHERE organization_id = ? AND directory_id = ? AND deleted = 1;

-- name: ListDirectoryChanges :many
-- Lists members whose account doesn't match what the directory reports.
-- Members it doesn't know aren't listed.
SELECT users.id, d.active FROM users
JOIN directory_connections c ON c.organization_id = users.organization_id AND c.provider = users.provider
JOIN directory_users d ON d.organization_id = users.organization_id AND d.directory_id = users.provider_user_id
WHERE users.organization_id = ? AND d.directory_id != '' AND users.role != 'owner'
  AND (users.suspended_by_directory = d.active
    OR (d.active != 0 AND users.pending_approval != 0 AND users.provider != 'github'));

-- name: RestoreFromDirectory :exec
-- The directory vouches for its active people, so they need no approval.
-- GitHub organizations also hold people from elsewhere, so theirs do.
UPDATE users SET suspended_by_directory = 0,
  pending_approval = CASE WHEN provider = 'github' THEN pending_approval ELSE 0 END
WHERE id = ? AND role != 'owner';

-- name: SuspendFromDirectory :exec
UPDATE users SET suspended_by_directory = 1 WHERE id = ? AND role != 'owner';

-- name: ListMembersOutsideDirectory :many
-- Lists members the directory can't suspend because nobody in it matches them.
SELECT * FROM users
WHERE users.organization_id = ? AND users.suspended = 0
  AND NOT EXISTS (
    SELECT 1 FROM directory_users d
    JOIN directory_connections c ON c.organization_id = d.organization_id
    WHERE d.organization_id = users.organization_id AND c.provider = users.provider
      AND d.directory_id = users.provider_user_id AND d.directory_id != '')
ORDER BY users.created_at;

-- name: SetGoogleDirectory :exec
INSERT INTO directory_connections (organization_id, provider, refresh_token, connected_as)
VALUES (?, 'google', ?, ?)
ON CONFLICT(organization_id) DO UPDATE SET refresh_token = excluded.refresh_token, connected_as = excluded.connected_as, last_error = '';

-- name: SetGitHubDirectory :exec
INSERT INTO directory_connections (organization_id, provider, installation_id, connected_as)
VALUES (?, 'github', ?, ?)
ON CONFLICT(organization_id) DO UPDATE SET installation_id = excluded.installation_id, connected_as = excluded.connected_as, last_error = '';

-- name: ListPolledDirectories :many
SELECT organization_id FROM directory_connections WHERE refresh_token != '' OR installation_id != 0;

-- name: SetDirectorySynced :execrows
UPDATE directory_connections SET last_sync_at = CURRENT_TIMESTAMP, last_error = ''
WHERE organization_id = ? AND refresh_token = ? AND installation_id = ?;

-- name: SetDirectorySyncError :exec
UPDATE directory_connections SET last_error = ?
WHERE organization_id = ? AND refresh_token = ? AND installation_id = ?;

-- name: ListEveryDirectoryUser :many
-- Includes the deleted ones.
SELECT * FROM directory_users WHERE organization_id = ?;

-- name: SaveDirectoryUser :exec
INSERT INTO directory_users (id, organization_id, directory_id, user_name, email, display_name, active, deleted)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(organization_id, directory_id) WHERE directory_id != '' DO UPDATE SET
  email = excluded.email, display_name = excluded.display_name, active = excluded.active,
  deleted = excluded.deleted, updated_at = CURRENT_TIMESTAMP;
