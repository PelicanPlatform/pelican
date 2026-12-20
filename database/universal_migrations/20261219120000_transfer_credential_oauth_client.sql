-- +goose Up
-- +goose StatementBegin

-- Record which registered OAuth client obtained a bootstrapped transfer
-- credential.  A refresh token is bound to the client it was issued to, so the
-- refresh grant must use that same client; before this column the server had to
-- guess it from (owner, issuer), which missed admin-shared clients.  Empty for
-- directly stored credentials and for rows written before this migration.
ALTER TABLE transfer_credentials
  ADD COLUMN oauth_client_id TEXT NOT NULL DEFAULT '';

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- SQLite cannot DROP COLUMN cleanly; the down migration is a no-op.
-- +goose StatementEnd
