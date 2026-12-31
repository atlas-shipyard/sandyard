//! Sandyard — Linux safety launcher for autonomous coding agents.
//!
//! All parts compile into one binary and share the types in [`types`].

pub mod address;
pub mod admit;
#[path = "push/github/commands.rs"]
pub mod app_commands;
pub mod attach;
pub mod budget;
pub mod calls;
pub mod check;
pub mod checkpoint;
pub mod cli;
pub mod conda;
pub mod control;
pub mod copy;
pub mod delete;
pub mod doorway;
pub mod escape;
pub mod filter;
pub mod folders;
pub mod follow;
pub mod frames;
#[cfg(test)]
#[path = "../tests/helpers/generated.rs"]
mod generated;
pub mod guidance;
pub mod handover;
pub mod hints;
pub mod json;
#[path = "json/commands.rs"]
pub mod json_commands;
#[path = "keys/commands.rs"]
pub mod key_commands;
pub mod keys;
pub mod land;
pub mod log;
pub mod logins;
pub mod ls;
pub mod memory;
pub mod model;
pub mod nono;
pub mod nono_words;
pub mod offline;
pub mod presets;
pub mod printed;
pub mod project_settings;
pub mod prove;
pub mod prune;
pub mod publish;
pub mod push;
pub mod report;
pub mod reserve;
pub mod result;
pub mod routes;
pub mod rules;
pub mod run;
pub mod safe_git;
pub mod secrets;
pub mod service;
pub mod session;
pub mod setup;
pub mod siblings;
pub mod socket_wall;
pub mod starter;
pub mod supervisor;
pub mod sync;
pub mod task;
pub mod terminal;
pub mod test;
#[cfg(test)]
mod text_properties;
mod timeout;
pub mod tools;
pub mod types;
pub mod unattended;
pub mod update;
pub mod upgrade;
pub mod wall;
mod work;
pub mod yards;
