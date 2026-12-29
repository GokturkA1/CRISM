#![forbid(unsafe_code)]
//! Offline Windows servicing engines: CBS features, `.inf`/DriverStore injection,
//! AppX/MSIX `AppxAllUserStore`, WIM-based `.ppkg`, `Intl`, and hybrid
//! `pending.xml` / `poqexec` deferral.

pub mod appx;
pub mod drivers;
pub mod features;
pub mod inf;
pub mod intl;
pub mod pending_xml;
pub mod ppkg;

pub use appx::{
    AppxAddOptions, AppxOptimizeReport, AppxPackageRecord, AppxStoreManager, StubPackageOption,
};
pub use drivers::{DriverRecord, DriverStoreManager};
pub use features::{CbsInstallState, DismInstallState, FeatureInfo, FeatureManager};
pub use inf::{InfPackage, InfParser, ServiceEntry};
pub use intl::{IntlManager, IntlSettings};
pub use pending_xml::{
    escape_xml, PendingXmlWriter, PoqOp, ServicingOutcome, PENDING_XML_REL_PATH,
};
pub use ppkg::{PpkgHandler, PpkgInfo};

/// Returns the crate version string.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
