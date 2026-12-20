-- +goose Up
-- +goose StatementBegin
-- Stage requests against archive-enabled exports (WLCG Tape REST "stage").
-- Capabilities are stored only as hashes.  seq is the request's event
-- sequence number: it advances on every file state change.  A request its
-- owner deleted is kept, with deleted_at set and out of every client's reach,
-- while its files still count against quotas.
CREATE TABLE archive_stage_requests (
    id              TEXT     PRIMARY KEY,
    user_id         TEXT     NOT NULL REFERENCES users(id),
    created_at      DATETIME NOT NULL,
    started_at      DATETIME,
    completed_at    DATETIME,
    manage_cap_hash TEXT     NOT NULL,
    status_cap_hash TEXT     NOT NULL,
    seq             INTEGER  NOT NULL DEFAULT 0,
    deleted_at      DATETIME
);
CREATE INDEX idx_archive_requests_user ON archive_stage_requests(user_id);
CREATE INDEX idx_archive_requests_completed ON archive_stage_requests(completed_at);

-- One row per file of a request.  A file is also the request's pin on the
-- object: the object is pinned while the row is admitted, neither released
-- nor cancelled nor failed, and its pin has not expired.  Paths are
-- federation paths; export is the federation prefix of the export that
-- holds the object, or empty when no archive-enabled export does.
-- admitted is set once the file fits its submitter's pin quota;
-- needs_recall says whether the backend had to act, or is expected to have
-- to, before the pin holds.  charged_until is how long a file that is no
-- longer waiting counts against quotas: to the end of its pin, or of the
-- online copy made for it where the archive cannot end that early.
CREATE TABLE archive_stage_files (
    request_id           TEXT     NOT NULL REFERENCES archive_stage_requests(id),
    path                 TEXT     NOT NULL,
    ordinal              INTEGER  NOT NULL,
    export               TEXT     NOT NULL DEFAULT '',
    size                 INTEGER  NOT NULL DEFAULT 0,
    pin_lifetime_seconds INTEGER  NOT NULL DEFAULT 0,
    hints                TEXT     NOT NULL DEFAULT '{}',
    state                TEXT     NOT NULL,
    error                TEXT     NOT NULL DEFAULT '',
    admitted             INTEGER  NOT NULL DEFAULT 0,
    needs_recall         INTEGER  NOT NULL DEFAULT 1,
    seq                  INTEGER  NOT NULL DEFAULT 0,
    started_at           DATETIME,
    finished_at          DATETIME,
    pin_expires_at       DATETIME,
    released_at          DATETIME,
    charged_until        DATETIME,
    PRIMARY KEY (request_id, path)
);
CREATE INDEX idx_archive_files_object ON archive_stage_files(export, path);
CREATE INDEX idx_archive_files_state ON archive_stage_files(state);
-- Finds the pins that have just expired.
CREATE INDEX idx_archive_files_pin_expiry ON archive_stage_files(pin_expires_at) WHERE released_at IS NULL;

-- Recalls in flight: one per object, shared by every request waiting on it.
-- A row exists from the moment a file waiting for the object is admitted
-- until the object is online or the recall has failed.  For an object that
-- was online when the file was submitted, the row starts in the 'unchecked'
-- state, and becomes a recall only if the object is found to need one.  id
-- tells a recall from later ones of the same object.
CREATE TABLE archive_recalls (
    id           TEXT     NOT NULL UNIQUE,
    export       TEXT     NOT NULL,
    path         TEXT     NOT NULL,
    state        TEXT     NOT NULL,
    batch_ref    TEXT     NOT NULL DEFAULT '',
    attempts     INTEGER  NOT NULL DEFAULT 0,
    queued_at    DATETIME NOT NULL,
    submitted_at DATETIME,
    PRIMARY KEY (export, path)
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS archive_recalls;
DROP INDEX IF EXISTS idx_archive_files_pin_expiry;
DROP INDEX IF EXISTS idx_archive_files_state;
DROP INDEX IF EXISTS idx_archive_files_object;
DROP TABLE IF EXISTS archive_stage_files;
DROP INDEX IF EXISTS idx_archive_requests_completed;
DROP INDEX IF EXISTS idx_archive_requests_user;
DROP TABLE IF EXISTS archive_stage_requests;
-- +goose StatementEnd
