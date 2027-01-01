-- +goose Up
-- +goose StatementBegin
-- Requests are listed newest first, everyone's or one user's, a page at a
-- time; these serve each page without sorting the table.  The user's
-- replaces the index on user_id alone, which it begins with.
CREATE INDEX idx_archive_requests_created ON archive_stage_requests(created_at, id);
CREATE INDEX idx_archive_requests_user_created ON archive_stage_requests(user_id, created_at, id);
DROP INDEX IF EXISTS idx_archive_requests_user;
-- The unfinished requests, in order: listed without reading the finished
-- ones, and searched oldest first for the queue's age.
CREATE INDEX idx_archive_requests_active ON archive_stage_requests(created_at, id)
  WHERE completed_at IS NULL AND deleted_at IS NULL;
-- The few deleted requests whose files still count.
CREATE INDEX idx_archive_requests_deleted ON archive_stage_requests(deleted_at) WHERE deleted_at IS NOT NULL;
-- Counts files by state and export from the index alone.  State leads, so
-- that a lookup by export alone is never drawn to it.
CREATE INDEX idx_archive_files_state_export ON archive_stage_files(state, export);
-- Finds the files still charged against quotas without reading those that
-- no longer are.
CREATE INDEX idx_archive_files_charged ON archive_stage_files(charged_until);
-- An object's files by state, which its lookups name; with state in the
-- index, SQLite prefers it to the index by state and export for them.
DROP INDEX IF EXISTS idx_archive_files_object;
CREATE INDEX idx_archive_files_object ON archive_stage_files(export, path, state);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_archive_files_object;
CREATE INDEX idx_archive_files_object ON archive_stage_files(export, path);
DROP INDEX IF EXISTS idx_archive_files_charged;
DROP INDEX IF EXISTS idx_archive_files_state_export;
DROP INDEX IF EXISTS idx_archive_requests_deleted;
DROP INDEX IF EXISTS idx_archive_requests_active;
CREATE INDEX IF NOT EXISTS idx_archive_requests_user ON archive_stage_requests(user_id);
DROP INDEX IF EXISTS idx_archive_requests_user_created;
DROP INDEX IF EXISTS idx_archive_requests_created;
-- +goose StatementEnd
