pub mod acknowledgements;
pub mod auth;
pub mod browser_approval;
pub mod browser_setup;
#[cfg(target_os = "macos")]
mod client_certificate;
pub mod clipboard_policy;
pub mod edit;
pub mod large_password;
pub mod paired_browsers;
pub mod releases;
pub mod search;
pub mod settings_page;
pub mod ssh_approval;
pub mod summary;
pub mod theme;
pub mod two_factor;
pub mod vault;
pub mod widgets;

pub mod shortcut_setup;
pub mod shortcuts;
