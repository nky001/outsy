//! Helper IPC messages. One JSON line per request and per response.

use crate::apply::{Preview, Report, Status};
use crate::plan::Plan;
use serde::{Deserialize, Serialize};

pub const HELPER_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Hello,
    /// Open the owned tunnel and pass its descriptor back (SCM_RIGHTS).
    OpenTun {
        name: String,
    },
    Preview {
        plan: Plan,
    },
    Apply {
        plan: Plan,
        expect_digest: Option<String>,
        confirm_within: Option<u64>,
    },
    Confirm {
        id: String,
    },
    Status,
    /// Re-apply the committed plan (or close). The single recovery owner.
    Reconcile,
    /// Raise the revocation floor: no plan below this generation may be applied.
    Floor {
        generation: u64,
    },
    Close,
    Teardown,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Response {
    Hello { version: u32, pid: u32 },
    Ok { message: String },
    Preview(Preview),
    Report(Report),
    Status(Status),
    Err { message: String, code: String },
}
