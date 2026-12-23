//! Library split so integration tests (tests/) can drive the router and
//! helpers without spinning the real server.

pub mod aliases;
pub mod config;
pub mod imapc;
pub mod mcp;
pub mod text;
pub mod tools;
pub mod usage;
