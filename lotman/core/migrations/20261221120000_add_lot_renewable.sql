-- +goose Up
-- +goose StatementBegin
-- Whether the lot is a generation the renewal scheduler made: one of the
-- successive lots that carry a namespace's reservation from window to window.
-- Only such lots continue one another. Fixed at creation.
ALTER TABLE lots ADD COLUMN renewable BOOLEAN NOT NULL DEFAULT 0;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE lots DROP COLUMN renewable;
-- +goose StatementEnd
