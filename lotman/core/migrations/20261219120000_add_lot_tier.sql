-- +goose Up
-- +goose StatementBegin
-- Which storage a lot accounts for: 'local' (where objects are written first)
-- or 'tiered' (the targets objects are moved to). Fixed at creation.
ALTER TABLE lots ADD COLUMN tier TEXT NOT NULL DEFAULT 'local';
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE lots DROP COLUMN tier;
-- +goose StatementEnd
