//! Persistence adapters: paths, advisory `flock`, secret-only `CredentialsStore`, and SQLite `SugarDb`.

pub mod credentials;
pub mod lock;
pub mod paths;
pub mod sqlite;

pub use credentials::{CredentialsFile, CredentialsStore, SensorCredentials};
pub use lock::{is_lock_held, with_path_lock, FileLock};
pub use paths::SugarPaths;
pub use sqlite::{
    denormalize_source, normalize_source, DbError, DbResult, ExportFormat, ExportKind, SugarDb,
    TelemetryExportRow, SCHEMA_VERSION,
};
