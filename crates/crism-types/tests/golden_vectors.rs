//! Integration test verifying `tests/vectors/base/manifest.json` integrity.

use std::path::PathBuf;

use crism_types::vectors::verify_manifest_dir;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("vectors")
        .join("base")
}

#[test]
fn golden_vector_manifest_matches_all_files() -> Result<(), crism_types::CrismError> {
    let report = verify_manifest_dir(&vectors_dir())?;
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.vector_count, 20);
    assert_eq!(report.unique_binary_count, 39);
    assert_eq!(report.total_file_count, 40);
    assert!(report.total_binary_bytes > 0);
    Ok(())
}
