-- Every Kyber prekey this crate uploads is a last-resort key, so it outlives
-- its first use. Recording the base key of each session it opened is how a
-- replayed prekey message is refused.

CREATE TABLE kyber_base_keys_seen (
    identity_kind TEXT NOT NULL CHECK (identity_kind IN ('aci', 'pni')),
    kyber_id      INTEGER NOT NULL,
    signed_id     INTEGER NOT NULL,
    base_key      BLOB    NOT NULL,
    PRIMARY KEY (identity_kind, kyber_id, signed_id, base_key)
);
