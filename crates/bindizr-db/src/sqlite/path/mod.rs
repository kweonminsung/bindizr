//! SQLite file paths, parent directories, and connection URLs.

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::{fs, io};

use crate::error::DatabaseError;

/// Create a SQLite file's parent directory with mode 0700 to protect TSIG secrets.
/// Leave existing directories, bare filenames, and `sqlite:`/`file:` URIs alone.
pub(crate) fn create_parent_dir(file_path: &str) -> Result<(), DatabaseError> {
    let file_path = file_path.trim();

    if file_path.starts_with("sqlite:") || file_path.starts_with("file:") {
        return Ok(());
    }

    let Some(parent) = Path::new(file_path)
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    else {
        return Ok(());
    };

    if parent.is_dir() {
        return Ok(());
    }

    let failed = |source: io::Error| DatabaseError::CreateSqliteDir {
        path: parent.to_path_buf(),
        source,
    };
    fs::create_dir_all(parent).map_err(failed)?;

    fs::set_permissions(parent, Permissions::from_mode(0o700)).map_err(failed)
}

/// Convert a configured SQLite path into a SQLx connection URL.
pub(crate) fn to_url(file_path: &str) -> Result<String, DatabaseError> {
    let file_path = file_path.trim();

    if file_path.is_empty() {
        return Err(DatabaseError::EmptySqlitePath);
    }

    if file_path.starts_with("sqlite:") {
        return Ok(file_path.to_string());
    }

    Ok(format!("sqlite:{file_path}"))
}

#[cfg(test)]
mod tests;
