//! The mihomo config template and its two variables.

use std::io;

use anyhow::Context;

use crate::types::{LoadedConfig, Result};
use crate::util;

const BUILT_IN: &str = include_str!("../assets/mihomo.yaml.tmpl");

/// The configured template, or the built-in one if none is configured or the
/// file does not exist. A file that exists but cannot be read is an error.
pub fn load(loaded: &LoadedConfig) -> Result<String> {
    let Some(configured) = &loaded.config.mihomo_template else {
        util::verbose(format_args!("using the built-in mihomo template"));
        return Ok(BUILT_IN.to_string());
    };
    let path = loaded.dir.join(configured);
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            util::verbose(format_args!(
                "mihomo template {} does not exist, using the built-in one",
                path.display()
            ));
            Ok(BUILT_IN.to_string())
        }
        Err(error) => {
            Err(error).with_context(|| format!("cannot read mihomo template {}", path.display()))
        }
    }
}

pub fn render(template: &str, host: &str, port: u16) -> String {
    template
        .replace("{{LISTEN_HOST}}", host)
        .replace("{{LISTEN_PORT}}", &port.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Config;

    fn load_with(template: Option<&str>) -> Result<String> {
        load(&LoadedConfig {
            config: Config {
                mihomo_template: template.map(Into::into),
                ..Config::default()
            },
            dir: env!("CARGO_MANIFEST_DIR").into(),
        })
    }

    #[test]
    fn renders_the_built_in_template() {
        let yaml = render(BUILT_IN, "127.0.0.1", 23456);
        assert!(yaml.starts_with("mixed-port: 23456\n"));
        assert!(yaml.contains("\nbind-address: '127.0.0.1'\n"));
        assert!(yaml.contains("\n    path: ./node.txt\n"));
        assert!(!yaml.contains("{{"));
        assert_eq!(yaml.lines().count(), BUILT_IN.lines().count());
    }

    #[test]
    fn replaces_every_occurrence_and_nothing_else() {
        assert_eq!(
            render(
                "{{LISTEN_PORT}} {{LISTEN_HOST}}:{{LISTEN_PORT}} {{OTHER}} {{ LISTEN_PORT }} {LISTEN_PORT} $1",
                "127.0.0.1",
                80
            ),
            "80 127.0.0.1:80 {{OTHER}} {{ LISTEN_PORT }} {LISTEN_PORT} $1"
        );
    }

    #[test]
    fn falls_back_only_when_absent() {
        assert_eq!(load_with(None).unwrap(), BUILT_IN);
        assert_eq!(load_with(Some("no/such.tmpl")).unwrap(), BUILT_IN);
        // Exists, but is a directory.
        assert!(load_with(Some("src")).is_err());
    }

    #[test]
    fn path_is_relative_to_the_config_or_absolute() {
        let absolute = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        for path in ["Cargo.toml", absolute] {
            assert!(load_with(Some(path)).unwrap().starts_with("[package]"));
        }
    }
}
