pub mod keycode;
pub mod messages;
pub mod path_safety;
pub mod tls;

pub use keycode::{Edge, KeyCode, MouseButton, OsKind};
pub use messages::{
    estimate_entries_bytes, estimate_entry_bytes, offer_chunk_ranges, offer_needs_chunking,
    read_frame, write_frame, write_frame_no_flush, ClipboardSyncPayload, ControlMessage,
    FileEntryMeta, InputEvent, LockState, ModifierState, TransferMode, TransferWireMessage,
    UpdateOfferMeta, MAX_FRAME_SIZE, MAX_OFFER_CHUNK_ENTRIES, OFFER_CHUNK_BYTE_BUDGET,
    OFFER_CHUNK_THRESHOLD_BYTES, PROTOCOL_VERSION, TRANSFER_CHUNK_SIZE,
};
pub use path_safety::{
    join_transfer_id, sanitize_relative_path, unique_destination_path, validate_transfer_id,
    PathSafetyError,
};
pub use tls::{
    build_client_config, compute_cert_fingerprint, derive_pairing_code, ensure_crypto_provider,
    ensure_identity, peer_cert_fingerprint, tighten_private_key_permissions, TlsIdentity,
};
