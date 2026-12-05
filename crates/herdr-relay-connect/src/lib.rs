pub mod cli;
pub mod config;
pub mod dial;
pub mod error;
pub mod hc;
pub mod pair;

pub use crate::cli::{
    ConnectStatusEntry, ConnectStatusReport, RemoveResult, RenameResult, collect_connect_status,
    format_pair_result, format_rename_result, format_status_report, rename_machine,
    run_connect_add, run_connect_rename, run_connect_rm, run_connect_status,
};
pub use crate::config::{
    ConnectConfig, DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_WS_FRAME_BYTES, DEFAULT_PAIR_TIMEOUT,
    DEFAULT_PING_INTERVAL, DEFAULT_PONG_TIMEOUT, DEFAULT_UNBIND_TIMEOUT,
};
pub use crate::dial::{best_effort_unbind, dial_with_io, run_connect_dial};
pub use crate::error::ConnectError;
pub use crate::hc::{
    HcMachineView, build_via_target, extract_binding_id_from_via_target, hc_machine_add,
    hc_machine_login, hc_machine_ls, hc_machine_rename, hc_machine_rm,
};
pub use crate::pair::{PairOptions, PairResult, pair_machine};
