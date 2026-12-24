-- +goose Up
-- +goose StatementBegin
-- on_read marks a stage request made by a read of its one file, which later
-- reads of the same file by the same user may share.
ALTER TABLE archive_stage_requests ADD COLUMN on_read INTEGER NOT NULL DEFAULT 0;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE archive_stage_requests DROP COLUMN on_read;
-- +goose StatementEnd
