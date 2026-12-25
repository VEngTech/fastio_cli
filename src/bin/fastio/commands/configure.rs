/// `fastio configure` command implementation.
///
/// Manages CLI profiles: create, list, set default, and show configuration.
use anyhow::{Context, Result};
use colored::Colorize;
use serde_json::json;

use crate::cli::ConfigureCommands;
use fastio_cli::auth::credentials::CredentialsFile;
use fastio_cli::config::{Config, DEFAULT_API_BASE, Profile};
use fastio_cli::output::{OutputConfig, OutputFormat};

/// Execute a configure subcommand.
pub fn execute(cmd: &ConfigureCommands, output: &OutputConfig) -> Result<()> {
    match cmd {
        ConfigureCommands::Init {
            name,
            api_base,
            auth_method,
        } => init_profile(name, api_base.as_deref(), auth_method.as_deref(), output),
        ConfigureCommands::List => list_profiles(output),
        ConfigureCommands::SetDefault { name } => set_default(name, output),
        ConfigureCommands::Show => show_config(output),
        ConfigureCommands::Delete { name } => delete_profile(name, output),
    }
}

/// Create or update a profile.
fn init_profile(
    name: &str,
    api_base: Option<&str>,
    auth_method: Option<&str>,
    output: &OutputConfig,
) -> Result<()> {
    let mut config = Config::load().context("failed to load configuration")?;

    let is_update = config.profiles.contains_key(name);
    let profile = merged_profile(config.profiles.get(name), api_base, auth_method);
    let Profile {
        api_base: base,
        auth_method: method,
    } = profile.clone();
    config.profiles.insert(name.to_owned(), profile);

    config.save().context("failed to save configuration")?;

    if output.quiet {
        return Ok(());
    }

    if output.format == OutputFormat::Json {
        let val = json!({
            "action": if is_update { "updated" } else { "created" },
            "profile": name,
            "api_base": base,
            "auth_method": method,
        });
        output.render(&val)?;
        return Ok(());
    }

    let action = if is_update { "Updated" } else { "Created" };
    eprintln!("{} profile '{}'", action.green().bold(), name.bold());
    eprintln!("  API base:    {base}");
    eprintln!("  Auth method: {method}");

    Ok(())
}

/// The profile to store: given values win, then the existing profile's, then
/// the defaults.
fn merged_profile(
    existing: Option<&Profile>,
    api_base: Option<&str>,
    auth_method: Option<&str>,
) -> Profile {
    Profile {
        api_base: api_base
            .or(existing.map(|p| p.api_base.as_str()))
            .unwrap_or(DEFAULT_API_BASE)
            .to_owned(),
        auth_method: auth_method
            .or(existing.map(|p| p.auth_method.as_str()))
            .unwrap_or("pkce")
            .to_owned(),
    }
}

/// List all configured profiles.
fn list_profiles(output: &OutputConfig) -> Result<()> {
    let config = Config::load().context("failed to load configuration")?;

    if output.format == OutputFormat::Json {
        let profiles: Vec<serde_json::Value> = config
            .profiles
            .iter()
            .map(|(name, profile)| {
                json!({
                    "name": name,
                    "api_base": profile.api_base,
                    "auth_method": profile.auth_method,
                    "default": name == &config.default_profile,
                })
            })
            .collect();
        output.render(&json!(profiles))?;
        return Ok(());
    }

    if output.quiet {
        return Ok(());
    }

    if config.profiles.is_empty() {
        eprintln!("No profiles configured. Run `fastio configure init` to create one.");
        return Ok(());
    }

    eprintln!("{}", "Configured profiles:".bold());
    for (name, profile) in &config.profiles {
        let default_marker = if name == &config.default_profile {
            " (default)".green().to_string()
        } else {
            String::new()
        };
        eprintln!("  {}{default_marker}", name.bold());
        eprintln!("    API base:    {}", profile.api_base);
        eprintln!("    Auth method: {}", profile.auth_method);
    }

    Ok(())
}

/// Set the default profile.
fn set_default(name: &str, output: &OutputConfig) -> Result<()> {
    let mut config = Config::load().context("failed to load configuration")?;

    if !config.profiles.contains_key(name) {
        anyhow::bail!(
            "Profile '{name}' does not exist. Run `fastio configure list` to see available profiles."
        );
    }

    name.clone_into(&mut config.default_profile);
    config.save().context("failed to save configuration")?;

    if output.quiet {
        return Ok(());
    }

    if output.format == OutputFormat::Json {
        output.render(&json!({"default_profile": name}))?;
        return Ok(());
    }

    eprintln!(
        "{} Default profile set to '{}'",
        "OK".green().bold(),
        name.bold()
    );

    Ok(())
}

/// Show the current configuration.
fn show_config(output: &OutputConfig) -> Result<()> {
    let config = Config::load().context("failed to load configuration")?;

    if output.format == OutputFormat::Json {
        let val = serde_json::to_value(&config).context("failed to serialize configuration")?;
        output.render(&val)?;
        return Ok(());
    }

    if output.quiet {
        return Ok(());
    }

    let path = config.path();
    eprintln!("{} {}", "Config file:".bold(), path.display());
    eprintln!("{} {}", "Default profile:".bold(), config.default_profile);
    eprintln!();

    for (name, profile) in &config.profiles {
        let default_marker = if name == &config.default_profile {
            " (default)".green().to_string()
        } else {
            String::new()
        };
        eprintln!("  {}{default_marker}", name.bold());
        eprintln!("    API base:    {}", profile.api_base);
        eprintln!("    Auth method: {}", profile.auth_method);
    }

    Ok(())
}

/// Delete a profile and its stored credentials. Returns whether it had any.
fn remove_profile(config: &mut Config, name: &str) -> Result<bool> {
    // Read first, so an unreadable credentials file fails before any change.
    let mut creds =
        CredentialsFile::load(&config.config_dir).context("failed to load credentials")?;
    config
        .delete_profile(name)
        .context("failed to delete profile")?;
    if creds.get(name).is_none() {
        return Ok(false);
    }
    creds.remove(name, &config.config_dir).with_context(|| {
        format!(
            "deleted profile '{name}' but could not remove its stored credentials; \
                 run `fastio --profile {name} auth logout`"
        )
    })?;
    Ok(true)
}

/// Delete a named profile.
fn delete_profile(name: &str, output: &OutputConfig) -> Result<()> {
    let mut config = Config::load().context("failed to load configuration")?;
    let credentials_removed = remove_profile(&mut config, name)?;

    if output.quiet {
        return Ok(());
    }

    if output.format == OutputFormat::Json {
        output.render(&json!({
            "deleted": name,
            "credentials_removed": credentials_removed,
        }))?;
        return Ok(());
    }

    eprintln!("{} Deleted profile '{}'", "OK".green().bold(), name.bold());
    if credentials_removed {
        eprintln!("  Its stored credentials were removed from this machine.");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastio_cli::auth::credentials::StoredCredentials;
    use secrecy::SecretString;

    fn staging() -> Profile {
        Profile {
            api_base: "https://staging.example/api".to_owned(),
            auth_method: "api_key".to_owned(),
        }
    }

    #[test]
    fn an_update_keeps_the_values_it_does_not_name() {
        let kept = merged_profile(Some(&staging()), None, None);
        assert_eq!(kept.api_base, "https://staging.example/api");
        assert_eq!(kept.auth_method, "api_key");

        let changed = merged_profile(Some(&staging()), None, Some("pkce"));
        assert_eq!(changed.api_base, "https://staging.example/api");
        assert_eq!(changed.auth_method, "pkce");

        let created = merged_profile(None, None, None);
        assert_eq!(created.api_base, DEFAULT_API_BASE);
        assert_eq!(created.auth_method, "pkce");
    }

    #[test]
    fn deleting_a_profile_removes_only_its_credentials() {
        let dir =
            std::env::temp_dir().join(format!("fastio-configure-delete-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut config = Config {
            config_dir: dir.clone(),
            ..Config::default()
        };
        config.profiles.insert("work".to_owned(), staging());
        config.profiles.insert("empty".to_owned(), staging());
        config.save().expect("save config");
        let mut creds = CredentialsFile::default();
        for name in ["default", "work"] {
            let record = StoredCredentials {
                token: Some(SecretString::from("t")),
                ..StoredCredentials::default()
            };
            creds.set(name, record, &dir).expect("seed credentials");
        }

        assert!(remove_profile(&mut config, "work").expect("delete work"));
        assert!(!remove_profile(&mut config, "empty").expect("delete empty"));
        // Refused deletions leave the credentials alone.
        assert!(remove_profile(&mut config, "default").is_err());

        let creds = CredentialsFile::load(&dir).expect("reload");
        assert!(creds.get("work").is_none());
        assert!(creds.get("default").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
