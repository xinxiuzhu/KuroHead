//! `kurohead` 底层库洛账号托管、共享限流池与跨插件授权总线服务插件（支持国服库街区与国际服）。

pub mod commands;
pub mod database;
pub mod http_pool;
pub mod overseas;
pub mod plugin;
pub mod protocol;
pub mod provider;
pub mod signin;
pub mod web;

#[cfg(test)]
mod tests;

pub use plugin::KuroheadPlugin;

use nuono_plugin::prelude::register_plugin;

register_plugin!(KuroheadPlugin);
