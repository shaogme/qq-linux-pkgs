use serde_json::{Map, Value, from_slice};
use url::Url;

use qq_release_core::{
    Architecture, ArtifactKey, DiscoveredArtifact, PACKAGE_DOWNLOAD_HOST, PC_CONFIG_URL,
    PackageFormat, REQUIRED_ARTIFACTS, ReleaseVersion, SourceConfig, SourceSnapshot,
};

use crate::{SourceError, duplicate_json::DuplicateKeyGuard};

const RELEASE_DATE_LENGTH: usize = 10;
const MAX_SOURCE_URL_BYTES: usize = 4 * 1024;
const MAX_FILENAME_BYTES: usize = 255;

pub(super) struct PcConfigParser;

impl PcConfigParser {
    pub(super) fn parse(body: &[u8]) -> Result<SourceSnapshot, SourceError> {
        DuplicateKeyGuard::validate(body).map_err(|_| SourceError::InvalidPcConfig)?;
        let document: Value = from_slice(body).map_err(|_| SourceError::InvalidPcConfig)?;
        let linux = document
            .get("Linux")
            .and_then(Value::as_object)
            .ok_or(SourceError::InvalidPcConfig)?;
        let version = linux
            .get("version")
            .and_then(Value::as_str)
            .and_then(|value| ReleaseVersion::parse(value).ok())
            .ok_or(SourceError::InvalidPcConfig)?;
        let update_date = linux
            .get("updateDate")
            .and_then(Value::as_str)
            .filter(|value| is_calendar_date(value))
            .ok_or(SourceError::InvalidPcConfig)?
            .to_owned();

        let mut artifacts = Vec::with_capacity(REQUIRED_ARTIFACTS.len());
        for key in REQUIRED_ARTIFACTS {
            let source_url = configured_url(linux, key).ok_or(SourceError::InvalidPcConfig)?;
            artifacts.push(parse_artifact(key, &version, source_url)?);
        }

        Ok(SourceSnapshot {
            source_config: SourceConfig {
                url: PC_CONFIG_URL.to_owned(),
                version,
                update_date,
            },
            artifacts,
        })
    }
}

fn configured_url(linux: &Map<String, Value>, key: ArtifactKey) -> Option<&str> {
    let field = match key.architecture() {
        Architecture::X86_64 => "x64DownloadUrl",
        Architecture::Arm64 => "armDownloadUrl",
        Architecture::Loongarch64 => return linux.get("loongarchDownloadUrl")?.as_str(),
    };
    let format = match key.format() {
        PackageFormat::Deb => "deb",
        PackageFormat::Rpm => "rpm",
        PackageFormat::Appimage => "appimage",
    };
    linux.get(field)?.get(format)?.as_str()
}

fn parse_artifact(
    key: ArtifactKey,
    version: &ReleaseVersion,
    source_url: &str,
) -> Result<DiscoveredArtifact, SourceError> {
    if source_url.len() > MAX_SOURCE_URL_BYTES
        || !source_url.starts_with(&format!("https://{PACKAGE_DOWNLOAD_HOST}/"))
        || source_url.contains(['?', '#', '\\'])
    {
        return Err(SourceError::UntrustedUrl);
    }
    let parsed_url = Url::parse(source_url).map_err(|_| SourceError::UntrustedUrl)?;
    if parsed_url.scheme() != "https"
        || parsed_url.host_str() != Some(PACKAGE_DOWNLOAD_HOST)
        || parsed_url.port().is_some()
        || !parsed_url.username().is_empty()
        || parsed_url.password().is_some()
        || parsed_url.query().is_some()
        || parsed_url.fragment().is_some()
        || parsed_url.as_str() != source_url
    {
        return Err(SourceError::UntrustedUrl);
    }
    let upstream_filename = parsed_url
        .path_segments()
        .and_then(|mut segments| segments.next_back())
        .filter(|filename| key.matches_upstream_filename(filename, version))
        .filter(|filename| filename.len() <= MAX_FILENAME_BYTES)
        .ok_or(SourceError::InvalidPcConfig)?
        .to_owned();

    Ok(DiscoveredArtifact {
        key,
        declared_version: version.clone(),
        upstream_filename,
        source_url: source_url.to_owned(),
    })
}

fn is_calendar_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != RELEASE_DATE_LENGTH
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let year = decimal_value(&bytes[0..4]);
    let month = decimal_value(&bytes[5..7]);
    let day = decimal_value(&bytes[8..10]);
    let month_length = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => return false,
    };
    year > 0 && (1..=month_length).contains(&day)
}

fn decimal_value(digits: &[u8]) -> u32 {
    digits
        .iter()
        .fold(0, |value, digit| value * 10 + u32::from(digit - b'0'))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, from_str, json};

    use qq_release_core::{Architecture, PackageFormat, REQUIRED_ARTIFACTS};

    use super::PcConfigParser;
    use crate::SourceError;

    const CAPTURED_CONFIG: &str = include_str!("../test-assets/pcconfig.json");

    #[test]
    fn parses_required_assets_and_ignores_stale_mips_link() {
        let snapshot = PcConfigParser::parse(CAPTURED_CONFIG.as_bytes()).expect("captured config");

        assert_eq!(snapshot.source_config.version.to_string(), "3.2.36");
        assert_eq!(snapshot.source_config.update_date, "2026-12-02");
        assert_eq!(snapshot.artifacts.len(), REQUIRED_ARTIFACTS.len());
        assert!(snapshot.artifacts.iter().all(|artifact| {
            artifact.declared_version.to_string() == "3.2.36"
                && !artifact.upstream_filename.contains("mips")
        }));
        assert!(snapshot.artifacts.iter().any(|artifact| {
            artifact.key.architecture() == Architecture::Arm64
                && artifact.key.format() == PackageFormat::Rpm
                && artifact.upstream_filename.contains("aarch64")
        }));
    }

    #[test]
    fn rejects_missing_or_stale_required_assets() {
        let mut missing: Value = from_str(CAPTURED_CONFIG).expect("JSON");
        missing["Linux"]["armDownloadUrl"]
            .as_object_mut()
            .expect("formats")
            .remove("appimage");
        assert!(matches!(
            PcConfigParser::parse(missing.to_string().as_bytes()),
            Err(SourceError::InvalidPcConfig)
        ));

        let mut stale: Value = from_str(CAPTURED_CONFIG).expect("JSON");
        stale["Linux"]["x64DownloadUrl"]["deb"] =
            json!("https://qqdl.gtimg.cn/qqfile/QQ_3.2.32_260812_amd64_01.deb");
        assert!(PcConfigParser::parse(stale.to_string().as_bytes()).is_err());
    }

    #[test]
    fn rejects_invalid_version_date_and_untrusted_url() {
        for (path, value) in [("version", "3.2.36-rc.1"), ("updateDate", "2026-02-29")] {
            let mut document: Value = from_str(CAPTURED_CONFIG).expect("JSON");
            document["Linux"][path] = json!(value);
            assert!(PcConfigParser::parse(document.to_string().as_bytes()).is_err());
        }

        for url in [
            "http://qqdl.gtimg.cn/QQ_3.2.36_261202_amd64_01.deb",
            "https://qqdl.gtimg.cn.evil.test/QQ_3.2.36_261202_amd64_01.deb",
            "https://qqdl.gtimg.cn:443/QQ_3.2.36_261202_amd64_01.deb",
            "https://qqdl.gtimg.cn@evil.test/QQ_3.2.36_261202_amd64_01.deb",
            "https://qqdl.gtimg.cn/QQ_3.2.36_261202_amd64_01.deb?token=secret",
        ] {
            let mut document: Value = from_str(CAPTURED_CONFIG).expect("JSON");
            document["Linux"]["x64DownloadUrl"]["deb"] = json!(url);
            assert!(matches!(
                PcConfigParser::parse(document.to_string().as_bytes()),
                Err(SourceError::UntrustedUrl)
            ));
        }
    }
}
