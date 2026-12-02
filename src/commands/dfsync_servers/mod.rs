use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use url::Url;

use crate::config::{AppConfig, CertHashPolicy, ServerConfig};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DfsyncServerEntry {
    #[serde(rename = "type")]
    pub server_type: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_check_path: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub h3_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_hash: Option<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

struct SelectedWebDavTarget<'a> {
    url: &'a str,
    h3_only: bool,
    use_server_cert_hash: bool,
}

pub fn generate_dfsync_servers(config: &AppConfig, profile_filter: Option<&str>) -> Result<String> {
    let mut out: BTreeMap<String, DfsyncServerEntry> = BTreeMap::new();

    let mut server_ids: Vec<&String> = config.servers.keys().collect();
    server_ids.sort();

    for server_id in server_ids {
        let server = config
            .servers
            .get(server_id)
            .ok_or_else(|| anyhow::anyhow!("Server '{}' not found while iterating", server_id))?;

        if server
            .generation_skip
            .iter()
            .any(|v| v.eq_ignore_ascii_case("dfsync"))
        {
            continue;
        }

        if let Some(filter) = profile_filter
            && server.profile.as_deref() != Some(filter)
        {
            continue;
        }

        match server.r#type.as_str() {
            "s3" => {
                validate_http_url(server_id, &server.url)?;
                out.insert(
                    server_id.clone(),
                    DfsyncServerEntry {
                        server_type: "s3".to_string(),
                        url: server.url.clone(),
                        profile: server.profile.clone(),
                        health_check_path: server.health_check_path.clone(),
                        h3_only: false,
                        cert_hash: None,
                    },
                );
            }
            "dfs_node" => {
                if let Some(entry) =
                    webdav_tus_entry(server_id, server, select_dfs_node_target(server))?
                {
                    out.insert(server_id.clone(), entry);
                }
            }
            "dfs_webtransport" => {
                if let Some(entry) =
                    webdav_tus_entry(server_id, server, select_dfs_webtransport_target(server))?
                {
                    out.insert(server_id.clone(), entry);
                }
            }
            "dfs_sftp" => {
                if let Some(entry) =
                    webdav_tus_entry(server_id, server, select_required_sync_target(server))?
                {
                    out.insert(server_id.clone(), entry);
                }
            }
            _ => {}
        }
    }

    serde_yaml::to_string(&out).context("Failed to serialize dfsync servers YAML")
}

fn required_sync_url(server: &ServerConfig) -> Option<&str> {
    server
        .sync_url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

fn non_empty_url(server: &ServerConfig) -> Option<&str> {
    let raw = server.url.trim();
    if raw.is_empty() { None } else { Some(raw) }
}

fn select_required_sync_target(server: &ServerConfig) -> Option<SelectedWebDavTarget<'_>> {
    required_sync_url(server).map(|url| SelectedWebDavTarget {
        url,
        h3_only: false,
        use_server_cert_hash: false,
    })
}

fn select_dfs_node_target(server: &ServerConfig) -> Option<SelectedWebDavTarget<'_>> {
    if let Some(target) = select_required_sync_target(server) {
        return Some(target);
    }

    if server.ssh_only {
        return None;
    }

    non_empty_url(server).map(|url| SelectedWebDavTarget {
        url,
        h3_only: server.h3_only,
        use_server_cert_hash: true,
    })
}

fn select_dfs_webtransport_target(server: &ServerConfig) -> Option<SelectedWebDavTarget<'_>> {
    if let Some(target) = select_required_sync_target(server) {
        return Some(target);
    }

    non_empty_url(server).map(|url| SelectedWebDavTarget {
        url,
        h3_only: true,
        use_server_cert_hash: true,
    })
}

fn webdav_tus_entry(
    server_id: &str,
    server: &ServerConfig,
    selected: Option<SelectedWebDavTarget<'_>>,
) -> Result<Option<DfsyncServerEntry>> {
    let Some(selected) = selected else {
        return Ok(None);
    };

    let normalized = normalize_dfsnode_sync_url(server_id, selected.url, selected.h3_only)?;
    let cert_hash = if selected.use_server_cert_hash && normalized.scheme() == "https" {
        match CertHashPolicy::from_option(&server.cert_hash)
            .map_err(|e| anyhow::anyhow!("Server '{}' has invalid cert_hash: {}", server_id, e))?
        {
            CertHashPolicy::ValidCert => None,
            CertHashPolicy::Trust => Some("trust".to_string()),
            policy @ CertHashPolicy::PinnedHex(_) => policy.as_hex_string(),
        }
    } else {
        None
    };

    Ok(Some(DfsyncServerEntry {
        server_type: "webdav_tus".to_string(),
        url: normalized.to_string(),
        profile: server.profile.clone(),
        health_check_path: server.health_check_path.clone(),
        h3_only: selected.h3_only,
        cert_hash,
    }))
}

fn validate_http_url(server_id: &str, raw_url: &str) -> Result<()> {
    let parsed = Url::parse(raw_url).with_context(|| {
        format!(
            "Server '{}' has invalid URL: {}",
            server_id,
            redact_url_userinfo(raw_url)
        )
    })?;
    validate_url_scheme(server_id, &parsed, raw_url)?;
    Ok(())
}

fn normalize_dfsnode_sync_url(server_id: &str, raw_url: &str, h3_only: bool) -> Result<Url> {
    let mut parsed = Url::parse(raw_url).with_context(|| {
        format!(
            "Server '{}' has invalid dfs_node sync URL: {}",
            server_id,
            redact_url_userinfo(raw_url)
        )
    })?;

    validate_url_scheme(server_id, &parsed, raw_url)?;
    if h3_only && parsed.scheme() != "https" {
        anyhow::bail!(
            "Server '{}' requires https:// URL for HTTP/3 sync in {}",
            server_id,
            redact_url_userinfo(raw_url)
        );
    }

    let query_pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| k != "expire_seconds")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    parsed.set_query(None);
    if !query_pairs.is_empty() {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in query_pairs {
            serializer.append_pair(&k, &v);
        }
        let query = serializer.finish();
        parsed.set_query(Some(&query));
    }

    if parsed.path().is_empty() {
        parsed.set_path("/");
    }

    Ok(parsed)
}

fn validate_url_scheme(server_id: &str, parsed: &Url, raw_url: &str) -> Result<()> {
    match parsed.scheme() {
        "http" | "https" => Ok(()),
        _ => anyhow::bail!(
            "Server '{}' has unsupported URL scheme in {}",
            server_id,
            redact_url_userinfo(raw_url)
        ),
    }
}

fn redact_url_userinfo(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };

    if parsed.username().is_empty() && parsed.password().is_none() {
        return raw_url.to_string();
    }

    if parsed.set_username("***").is_err() {
        return raw_url.to_string();
    }
    let _ = parsed.set_password(None);
    parsed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn parse_app_config(yaml: &str) -> AppConfig {
        serde_yaml::from_str(yaml).unwrap()
    }

    fn parse_generated(yaml: &str) -> HashMap<String, DfsyncServerEntry> {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn test_generate_s3_passthrough() {
        let config = parse_app_config(
            r#"
servers:
  minio1:
    id: minio1
    type: s3
    url: "http://ak:sk@127.0.0.1:9000/prefix?bucket=test&region=us-east-1"
resources: {}
plugins: {}
"#,
        );

        let generated = generate_dfsync_servers(&config, None).unwrap();
        let map = parse_generated(&generated);

        assert_eq!(map.len(), 1);
        assert_eq!(map["minio1"].server_type, "s3");
        assert_eq!(
            map["minio1"].url,
            "http://ak:sk@127.0.0.1:9000/prefix?bucket=test&region=us-east-1"
        );
    }

    #[test]
    fn test_generate_dfs_node_from_url() {
        let config = parse_app_config(
            r#"
servers:
  node1:
    id: node1
    type: dfs_node
    url: "http://u:p@127.0.0.1:8080/dav?expire_seconds=3600"
resources: {}
plugins: {}
"#,
        );

        let generated = generate_dfsync_servers(&config, None).unwrap();
        let map = parse_generated(&generated);

        assert_eq!(map["node1"].server_type, "webdav_tus");
        assert_eq!(map["node1"].url, "http://u:p@127.0.0.1:8080/dav");
    }

    #[test]
    fn test_generate_dfs_node_prefers_sync_url() {
        let config = parse_app_config(
            r#"
servers:
  node1:
    id: node1
    type: dfs_node
    url: "http://u:p@127.0.0.1:8080/original"
    sync_url: "http://su:sp@127.0.0.1:8080/dav"
resources: {}
plugins: {}
"#,
        );

        let generated = generate_dfsync_servers(&config, None).unwrap();
        let map = parse_generated(&generated);
        assert_eq!(map["node1"].url, "http://su:sp@127.0.0.1:8080/dav");
    }

    #[test]
    fn test_generate_dfs_webtransport_prefers_sync_url() {
        let config = parse_app_config(
            r#"
servers:
  wt1:
    id: wt1
    type: dfs_webtransport
    url: "https://u:p@127.0.0.1:443/"
    sync_url: "http://su:sp@127.0.0.1:8080/dav?expire_seconds=3600"
    cert_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
resources: {}
plugins: {}
"#,
        );

        let generated = generate_dfsync_servers(&config, None).unwrap();
        let map = parse_generated(&generated);
        assert_eq!(map["wt1"].server_type, "webdav_tus");
        assert_eq!(map["wt1"].url, "http://su:sp@127.0.0.1:8080/dav");
        assert!(!map["wt1"].h3_only);
        assert_eq!(map["wt1"].cert_hash, None);
    }

    #[test]
    fn test_generate_dfs_webtransport_falls_back_to_h3_url() {
        let config = parse_app_config(
            r#"
servers:
  wt1:
    id: wt1
    type: dfs_webtransport
    url: "https://u:p@127.0.0.1:4433/?expire_seconds=3600"
    cert_hash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
resources: {}
plugins: {}
"#,
        );

        let generated = generate_dfsync_servers(&config, None).unwrap();
        let map = parse_generated(&generated);
        assert_eq!(map["wt1"].server_type, "webdav_tus");
        assert_eq!(map["wt1"].url, "https://u:p@127.0.0.1:4433/");
        assert!(map["wt1"].h3_only);
        assert_eq!(
            map["wt1"].cert_hash.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
    }

    #[test]
    fn test_generate_dfs_node_h3_only_falls_back_to_url_with_trust_cert() {
        let config = parse_app_config(
            r#"
servers:
  node_h3:
    id: node_h3
    type: dfs_node
    url: "https://u:p@127.0.0.1:4433/"
    h3_only: true
    cert_hash: "TRUST"
resources: {}
plugins: {}
"#,
        );

        let generated = generate_dfsync_servers(&config, None).unwrap();
        let map = parse_generated(&generated);
        assert_eq!(map["node_h3"].server_type, "webdav_tus");
        assert_eq!(map["node_h3"].url, "https://u:p@127.0.0.1:4433/");
        assert!(map["node_h3"].h3_only);
        assert_eq!(map["node_h3"].cert_hash.as_deref(), Some("trust"));
    }

    #[test]
    fn test_generate_dfs_node_h3_only_rejects_http_url() {
        let config = parse_app_config(
            r#"
servers:
  node_h3:
    id: node_h3
    type: dfs_node
    url: "http://u:p@127.0.0.1:8080/"
    h3_only: true
resources: {}
plugins: {}
"#,
        );

        let err = generate_dfsync_servers(&config, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("requires https:// URL"));
        assert!(!err.contains("u:p@"));
    }

    #[test]
    fn test_generate_dfs_sftp_requires_sync_url() {
        let config = parse_app_config(
            r#"
servers:
  sftp1:
    id: sftp1
    type: dfs_sftp
    url: "sftp://u:p@127.0.0.1:22/"
    sync_url: "https://su:sp@127.0.0.1:8443/dav"
    ssh_fingerprint: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
resources: {}
plugins: {}
"#,
        );

        let generated = generate_dfsync_servers(&config, None).unwrap();
        let map = parse_generated(&generated);
        assert_eq!(map["sftp1"].server_type, "webdav_tus");
        assert_eq!(map["sftp1"].url, "https://su:sp@127.0.0.1:8443/dav");
    }

    #[test]
    fn test_skip_dfs_sftp_without_sync_url() {
        let config = parse_app_config(
            r#"
servers:
  sftp1:
    id: sftp1
    type: dfs_sftp
    url: "sftp://u:p@127.0.0.1:22/"
    ssh_fingerprint: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
resources: {}
plugins: {}
"#,
        );

        let generated = generate_dfsync_servers(&config, None).unwrap();
        let map = parse_generated(&generated);
        assert!(!map.contains_key("sftp1"));
    }

    #[test]
    fn test_skip_dfs_node_ssh_only_without_sync_url() {
        let config = parse_app_config(
            r#"
servers:
  node1:
    id: node1
    type: dfs_node
    url: "http://u:p@127.0.0.1:8080/"
    ssh_only: true
resources: {}
plugins: {}
"#,
        );

        let generated = generate_dfsync_servers(&config, None).unwrap();
        let map = parse_generated(&generated);
        assert!(!map.contains_key("node1"));
    }

    #[test]
    fn test_generation_skip_and_profile_filter() {
        let config = parse_app_config(
            r#"
servers:
  node_a:
    id: node_a
    type: dfs_node
    profile: alpha
    url: "http://u:p@127.0.0.1:8080/"
    generation_skip: ["dfsync"]
  node_b:
    id: node_b
    type: dfs_node
    profile: beta
    url: "http://u:p@127.0.0.1:8081/"
resources: {}
plugins: {}
"#,
        );

        let generated = generate_dfsync_servers(&config, Some("beta")).unwrap();
        let map = parse_generated(&generated);
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("node_b"));
    }

    #[test]
    fn test_redacted_error_for_invalid_scheme() {
        let config = parse_app_config(
            r#"
servers:
  bad:
    id: bad
    type: s3
    url: "ftp://ak:sk@example.com/b"
resources: {}
plugins: {}
"#,
        );

        let err = generate_dfsync_servers(&config, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ftp://***@example.com/b"));
        assert!(!err.contains("ak:sk@"));
    }
}
