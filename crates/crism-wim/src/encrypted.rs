//! User-keyed encrypted stream adapter delegating to [`EncryptedStreamProvider`].
//!
//! No embedded keys or `WLPWM` decryption logic exist in `crism`.

use std::io::Read;

use crism_types::{
    CrismError, EncryptedStreamParams, EncryptedStreamProvider, ReadSeek, Result,
    UnconfiguredEncryptedStreamProvider,
};

/// Opens an encrypted WIM/ESD source using a caller-supplied [`EncryptedStreamProvider`].
pub fn open_encrypted_bytes(
    source: Box<dyn ReadSeek>,
    provider: &dyn EncryptedStreamProvider,
    params: &EncryptedStreamParams,
) -> Result<Vec<u8>> {
    let mut reader = provider.open(source, params)?;
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|err| CrismError::decryption_failed(err.to_string()))?;
    Ok(buf)
}

/// Convenience helper using the default [`UnconfiguredEncryptedStreamProvider`],
/// which always returns [`CrismError::unsupported`] (`50`).
pub fn open_with_default_provider(
    source: Box<dyn ReadSeek>,
    params: &EncryptedStreamParams,
) -> Result<Vec<u8>> {
    let provider = UnconfiguredEncryptedStreamProvider;
    open_encrypted_bytes(source, &provider, params)
}
