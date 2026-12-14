//! The networks a device joins. A network is not a proxy: its names and addresses are its own
//! before any mode or rule is asked, and it runs for as long as the core does.

#[cfg(feature = "upstream-mesh")]
mod attempt;
#[cfg(feature = "upstream-mesh")]
mod claims;
#[cfg(feature = "upstream-mesh")]
mod control;
#[cfg(feature = "upstream-mesh")]
pub mod digest;
#[cfg(feature = "upstream-mesh")]
mod inbox;
#[cfg(test)]
#[path = "tests/alloc.rs"]
#[cfg(feature = "upstream-mesh")]
mod inline_alloc;
#[cfg(feature = "upstream-mesh")]
mod inline_gate;
#[cfg(feature = "upstream-mesh")]
mod launch;
#[cfg(feature = "upstream-mesh")]
mod outbound;
#[cfg(feature = "upstream-mesh")]
mod receipts;
#[cfg(feature = "upstream-mesh")]
mod remembered;
#[cfg(feature = "upstream-mesh")]
mod service;
#[cfg(feature = "upstream-mesh")]
mod service_start;
#[cfg(feature = "upstream-mesh")]
mod slot;
#[cfg(feature = "upstream-mesh")]
mod slot_view;
#[cfg(feature = "upstream-mesh")]
mod tailnet;
#[cfg(feature = "test-support")]
#[cfg(feature = "upstream-mesh")]
pub mod test_support;
#[cfg(any(test, feature = "test-support"))]
#[cfg(feature = "upstream-mesh")]
mod testing;
#[cfg(feature = "upstream-mesh")]
mod tunnel;
#[cfg(feature = "upstream-mesh")]
mod via;

#[cfg(feature = "upstream-mesh")]
pub use claims::{Claims, LeftOut};
#[cfg(feature = "upstream-mesh")]
pub use remembered::{SUFFIXES_FILE, StateFile};
#[cfg(feature = "upstream-mesh")]
pub use service::{
    Committed, Mesh, MeshPlan, ReconcileGoal, ReconcileOutcome, Staged, StagedToken, Stale,
    TailscaleSpec,
};
#[cfg(feature = "upstream-mesh")]
pub use slot::{StagedGuard, TailnetSlot};
#[cfg(feature = "upstream-mesh")]
pub use tailnet::Snapshot;

pub mod directory;
pub use directory::Directory;
