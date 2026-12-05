use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    str::from_utf8,
};

use rpm::PackageMetadata;

use qq_release_core::{Architecture, DiscoveredArtifact, PackageFormat, ReleaseVersion};

use crate::SourceError;

const DEB_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_HEADER_SIZE: u64 = 60;
const ELF_HEADER_SIZE: usize = 64;

struct ElfHeader {
    file_type: u16,
    machine: u16,
    version: u32,
    size: u16,
}

pub(super) struct PackageValidator;

impl PackageValidator {
    pub(super) fn validate(path: &Path, artifact: &DiscoveredArtifact) -> Result<(), SourceError> {
        match artifact.key.format() {
            PackageFormat::Deb => validate_deb(path),
            PackageFormat::Rpm => validate_rpm(path, artifact),
            PackageFormat::Appimage => validate_appimage(path, artifact.key.architecture()),
        }
    }
}

fn validate_deb(path: &Path) -> Result<(), SourceError> {
    let mut package = File::open(path).map_err(SourceError::from)?;
    let file_size = package.metadata().map_err(SourceError::from)?.len();
    let mut magic = [0; DEB_MAGIC.len()];
    package
        .read_exact(&mut magic)
        .map_err(|_| SourceError::InvalidPackage {
            reason: "DEB ar signature is truncated",
        })?;
    if &magic != DEB_MAGIC {
        return Err(SourceError::InvalidPackage {
            reason: "DEB ar signature is invalid",
        });
    }

    let mut found_debian_binary = false;
    let mut found_control = false;
    let mut found_data = false;
    let mut member_count = 0_u64;
    while package.stream_position().map_err(SourceError::from)? < file_size {
        let mut header = [0; AR_HEADER_SIZE as usize];
        package
            .read_exact(&mut header)
            .map_err(|_| SourceError::InvalidPackage {
                reason: "DEB archive member header is truncated",
            })?;
        if &header[58..60] != b"`\n" {
            return Err(SourceError::InvalidPackage {
                reason: "DEB archive member header has an invalid trailer",
            });
        }
        let name = from_utf8(&header[..16])
            .map_err(|_| SourceError::InvalidPackage {
                reason: "DEB archive member name is not UTF-8",
            })?
            .trim()
            .trim_end_matches('/');
        let member_size = from_utf8(&header[48..58])
            .map_err(|_| SourceError::InvalidPackage {
                reason: "DEB archive member size is invalid",
            })?
            .trim()
            .parse::<u64>()
            .map_err(|_| SourceError::InvalidPackage {
                reason: "DEB archive member size is invalid",
            })?;
        let member_start = package.stream_position().map_err(SourceError::from)?;
        let member_end = member_start
            .checked_add(member_size)
            .filter(|end| *end <= file_size)
            .ok_or(SourceError::InvalidPackage {
                reason: "DEB archive member exceeds file size",
            })?;

        match name {
            "debian-binary" => {
                if member_count != 0 || found_debian_binary || member_size != 4 {
                    return Err(SourceError::InvalidPackage {
                        reason: "DEB debian-binary member is missing, duplicated, or misplaced",
                    });
                }
                let mut version = [0; 4];
                package
                    .read_exact(&mut version)
                    .map_err(|_| SourceError::InvalidPackage {
                        reason: "DEB debian-binary member is truncated",
                    })?;
                found_debian_binary = version == *b"2.0\n";
            }
            name if is_tar_member(name, "control") => {
                if !found_debian_binary {
                    return Err(SourceError::InvalidPackage {
                        reason: "DEB control archive member is misplaced",
                    });
                }
                if found_control || found_data {
                    return Err(SourceError::InvalidPackage {
                        reason: "DEB control archive member is duplicated or misplaced",
                    });
                }
                found_control = true;
            }
            name if is_tar_member(name, "data") => {
                if !found_control {
                    return Err(SourceError::InvalidPackage {
                        reason: "DEB control archive member is missing or unsupported",
                    });
                }
                if found_data {
                    return Err(SourceError::InvalidPackage {
                        reason: "DEB data archive member is duplicated",
                    });
                }
                found_data = true;
            }
            _ => {}
        }

        let next_member = member_end
            .checked_add(member_size % 2)
            .filter(|end| *end <= file_size)
            .ok_or(SourceError::InvalidPackage {
                reason: "DEB archive padding exceeds file size",
            })?;
        if member_size % 2 == 1 {
            package
                .seek(SeekFrom::Start(member_end))
                .map_err(SourceError::from)?;
            let mut padding = [0; 1];
            package
                .read_exact(&mut padding)
                .map_err(|_| SourceError::InvalidPackage {
                    reason: "DEB archive padding is truncated",
                })?;
            if padding != *b"\n" {
                return Err(SourceError::InvalidPackage {
                    reason: "DEB archive member padding is invalid",
                });
            }
        }
        package
            .seek(SeekFrom::Start(next_member))
            .map_err(SourceError::from)?;
        member_count += 1;
    }

    if package.stream_position().map_err(SourceError::from)? != file_size {
        return Err(SourceError::InvalidPackage {
            reason: "DEB archive has trailing bytes",
        });
    }
    if !found_debian_binary {
        return Err(SourceError::InvalidPackage {
            reason: "DEB debian-binary member is missing or invalid",
        });
    }
    if !found_control {
        return Err(SourceError::InvalidPackage {
            reason: "DEB control archive member is missing or unsupported",
        });
    }
    if !found_data {
        return Err(SourceError::InvalidPackage {
            reason: "DEB data archive member is missing or unsupported",
        });
    }
    Ok(())
}

fn is_tar_member(name: &str, member: &str) -> bool {
    let Some(compression) = name.strip_prefix(&format!("{member}.tar.")) else {
        return name == format!("{member}.tar");
    };
    matches!(compression, "gz" | "xz" | "bz2" | "lzma" | "zst" | "lz4")
}

fn rpm_version_matches(package_version: &str, discovered_version: &ReleaseVersion) -> bool {
    let expected_version = discovered_version.to_string();
    if package_version == expected_version {
        return true;
    }
    let Some(build_id) = package_version
        .strip_prefix(&expected_version)
        .and_then(|suffix| suffix.strip_prefix('_'))
    else {
        return false;
    };
    !build_id.is_empty() && build_id.bytes().all(|byte| byte.is_ascii_digit())
}

fn validate_rpm(path: &Path, artifact: &DiscoveredArtifact) -> Result<(), SourceError> {
    let metadata = PackageMetadata::open(path).map_err(|_| SourceError::InvalidPackage {
        reason: "RPM metadata is malformed",
    })?;
    let package_version = metadata
        .get_version()
        .map_err(|_| SourceError::InvalidPackage {
            reason: "RPM version metadata is unreadable",
        })?;
    let package_architecture = metadata
        .get_arch()
        .map_err(|_| SourceError::InvalidPackage {
            reason: "RPM architecture metadata is unreadable",
        })?;
    let expected_architecture = match artifact.key.architecture() {
        Architecture::X86_64 => "x86_64",
        Architecture::Arm64 => "aarch64",
        Architecture::Loongarch64 => {
            return Err(SourceError::InvalidPackage {
                reason: "RPM architecture is unsupported for this package",
            });
        }
    };
    if !rpm_version_matches(package_version, &artifact.declared_version)
        || package_architecture != expected_architecture
    {
        let reason = if !rpm_version_matches(package_version, &artifact.declared_version) {
            "RPM version does not match the discovered version"
        } else {
            "RPM architecture does not match the discovered architecture"
        };
        return Err(SourceError::InvalidPackage { reason });
    }
    Ok(())
}

fn validate_appimage(path: &Path, architecture: Architecture) -> Result<(), SourceError> {
    let mut package = File::open(path).map_err(SourceError::from)?;
    let mut header = [0; ELF_HEADER_SIZE];
    package
        .read_exact(&mut header)
        .map_err(|_| SourceError::InvalidPackage {
            reason: "AppImage ELF header is truncated",
        })?;
    if &header[..4] != b"\x7fELF" {
        return Err(SourceError::InvalidPackage {
            reason: "AppImage does not start with an ELF header",
        });
    }
    if header[4] != 2 {
        return Err(SourceError::InvalidPackage {
            reason: "AppImage ELF class is not 64-bit",
        });
    }
    if header[6] != 1 {
        return Err(SourceError::InvalidPackage {
            reason: "AppImage ELF identification version is invalid",
        });
    }
    let elf_header = match header[5] {
        1 => ElfHeader {
            file_type: u16::from_le_bytes([header[16], header[17]]),
            machine: u16::from_le_bytes([header[18], header[19]]),
            version: u32::from_le_bytes([header[20], header[21], header[22], header[23]]),
            size: u16::from_le_bytes([header[52], header[53]]),
        },
        2 => ElfHeader {
            file_type: u16::from_be_bytes([header[16], header[17]]),
            machine: u16::from_be_bytes([header[18], header[19]]),
            version: u32::from_be_bytes([header[20], header[21], header[22], header[23]]),
            size: u16::from_be_bytes([header[52], header[53]]),
        },
        _ => {
            return Err(SourceError::InvalidPackage {
                reason: "AppImage ELF byte order is invalid",
            });
        }
    };
    if !matches!(elf_header.file_type, 2 | 3)
        || elf_header.version != 1
        || elf_header.size != ELF_HEADER_SIZE as u16
    {
        return Err(SourceError::InvalidPackage {
            reason: "AppImage ELF type, version, or header size is invalid",
        });
    }
    let expected_machine = match architecture {
        Architecture::X86_64 => 62,
        Architecture::Arm64 => 183,
        Architecture::Loongarch64 => 258,
    };
    if elf_header.machine != expected_machine {
        return Err(SourceError::InvalidPackage {
            reason: "AppImage ELF machine does not match the discovered architecture",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        env::temp_dir,
        fs::{File, remove_file},
        io::Write,
        path::{Path, PathBuf},
        process::id,
        sync::atomic::{AtomicU64, Ordering},
    };

    use qq_release_core::{
        Architecture, ArtifactKey, DiscoveredArtifact, PackageFormat, ReleaseVersion,
    };
    use rpm::{BuildConfig, CompressionType, PackageBuilder};

    use super::PackageValidator;
    use crate::SourceError;

    static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(0);

    struct TemporaryFile {
        path: PathBuf,
    }

    impl TemporaryFile {
        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TemporaryFile {
        fn drop(&mut self) {
            let _ = remove_file(&self.path);
        }
    }

    fn discovered(format: PackageFormat, architecture: Architecture) -> DiscoveredArtifact {
        let version = ReleaseVersion::parse("3.2.36").expect("valid version");
        let key = ArtifactKey::new(architecture, format);
        let upstream_filename = match (architecture, format) {
            (Architecture::X86_64, PackageFormat::Deb) => "QQ_3.2.36_261202_amd64_01.deb",
            (Architecture::X86_64, PackageFormat::Rpm) => "QQ_3.2.36_261202_x86_64_01.rpm",
            (Architecture::X86_64, PackageFormat::Appimage) => {
                "QQ_3.2.36_261202_x86_64_01.AppImage"
            }
            (Architecture::Arm64, PackageFormat::Deb) => "QQ_3.2.36_261202_arm64_01.deb",
            (Architecture::Arm64, PackageFormat::Rpm) => "QQ_3.2.36_261202_aarch64_01.rpm",
            (Architecture::Arm64, PackageFormat::Appimage) => "QQ_3.2.36_261202_arm64_01.AppImage",
            (Architecture::Loongarch64, PackageFormat::Deb) => {
                "QQ_3.2.36_261202_loongarch64_01.deb"
            }
            _ => panic!("unsupported test asset key"),
        };
        DiscoveredArtifact {
            key,
            declared_version: version,
            upstream_filename: upstream_filename.to_owned(),
            source_url: format!("https://qqdl.gtimg.cn/{upstream_filename}"),
        }
    }

    fn temporary_file(bytes: &[u8]) -> TemporaryFile {
        let path = temp_dir().join(format!(
            "qq-release-source-test-{}-{}.package",
            id(),
            NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = File::create(&path).expect("temporary file");
        file.write_all(bytes).expect("write test package");
        TemporaryFile { path }
    }

    fn rpm_package(version: &str, architecture: &str) -> Vec<u8> {
        let mut builder =
            PackageBuilder::new("qq", version, "MIT", architecture, "validation fixture");
        builder.using_config(BuildConfig::default().compression(CompressionType::None));
        let package = builder.build().expect("build RPM fixture");
        let mut bytes = Vec::new();
        package.write(&mut bytes).expect("serialize RPM fixture");
        bytes
    }

    fn ar_member(name: &str, contents: &[u8], archive: &mut Vec<u8>) {
        let name_field = format!("{name}/");
        let header = format!(
            "{name_field:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            0o100644,
            contents.len()
        );
        assert_eq!(header.len(), 60);
        archive.extend_from_slice(header.as_bytes());
        archive.extend_from_slice(contents);
        if contents.len() % 2 == 1 {
            archive.push(b'\n');
        }
    }

    #[test]
    fn validates_deb_archive_members_and_rejects_truncation() {
        let artifact = discovered(PackageFormat::Deb, Architecture::X86_64);
        let mut archive = b"!<arch>\n".to_vec();
        ar_member("debian-binary", b"2.0\n", &mut archive);
        ar_member("control.tar.xz", b"control", &mut archive);
        ar_member("data.tar.xz", b"data", &mut archive);
        let valid = temporary_file(&archive);
        assert!(PackageValidator::validate(valid.path(), &artifact).is_ok());

        archive.pop();
        let truncated = temporary_file(&archive);
        assert!(matches!(
            PackageValidator::validate(truncated.path(), &artifact),
            Err(SourceError::InvalidPackage { .. })
        ));
    }

    #[test]
    fn deb_requires_ordered_members_and_valid_tar_compression_names() {
        let artifact = discovered(PackageFormat::Deb, Architecture::X86_64);
        let mut archive = b"!<arch>\n".to_vec();
        ar_member("debian-binary", b"2.0\n", &mut archive);
        ar_member("control.tar.bad", b"control", &mut archive);
        ar_member("data.tar.xz", b"data", &mut archive);
        let invalid_compression = temporary_file(&archive);
        assert!(matches!(
            PackageValidator::validate(invalid_compression.path(), &artifact),
            Err(SourceError::InvalidPackage {
                reason: "DEB control archive member is missing or unsupported"
            })
        ));

        let mut archive = b"!<arch>\n".to_vec();
        ar_member("debian-binary", b"2.0\n", &mut archive);
        ar_member("data.tar.xz", b"data", &mut archive);
        ar_member("control.tar.xz", b"control", &mut archive);
        let out_of_order = temporary_file(&archive);
        assert!(matches!(
            PackageValidator::validate(out_of_order.path(), &artifact),
            Err(SourceError::InvalidPackage { .. })
        ));
    }

    #[test]
    fn appimage_requires_a_64_bit_elf_for_the_declared_architecture() {
        let artifact = discovered(PackageFormat::Appimage, Architecture::Arm64);
        let mut header = [0; 64];
        header[..4].copy_from_slice(b"\x7fELF");
        header[4] = 2;
        header[5] = 1;
        header[6] = 1;
        header[16..18].copy_from_slice(&3_u16.to_le_bytes());
        header[18..20].copy_from_slice(&183_u16.to_le_bytes());
        header[20..24].copy_from_slice(&1_u32.to_le_bytes());
        header[52..54].copy_from_slice(&64_u16.to_le_bytes());
        let valid = temporary_file(&header);
        assert!(PackageValidator::validate(valid.path(), &artifact).is_ok());

        header[18..20].copy_from_slice(&62_u16.to_le_bytes());
        let wrong_architecture = temporary_file(&header);
        assert!(matches!(
            PackageValidator::validate(wrong_architecture.path(), &artifact),
            Err(SourceError::InvalidPackage {
                reason: "AppImage ELF machine does not match the discovered architecture"
            })
        ));

        header[18..20].copy_from_slice(&183_u16.to_le_bytes());
        header[6] = 0;
        let invalid_version = temporary_file(&header);
        assert!(matches!(
            PackageValidator::validate(invalid_version.path(), &artifact),
            Err(SourceError::InvalidPackage { .. })
        ));

        let too_short = temporary_file(b"\x7fELF");
        assert!(PackageValidator::validate(too_short.path(), &artifact).is_err());
    }

    #[test]
    fn rejects_non_rpm_bytes_without_invoking_system_tools() {
        let artifact = discovered(PackageFormat::Rpm, Architecture::X86_64);
        let invalid = temporary_file(b"not an rpm");
        assert!(matches!(
            PackageValidator::validate(invalid.path(), &artifact),
            Err(SourceError::InvalidPackage { .. })
        ));
    }

    #[test]
    fn rpm_metadata_must_match_the_discovered_version_and_architecture() {
        let artifact = discovered(PackageFormat::Rpm, Architecture::X86_64);
        let valid = temporary_file(&rpm_package("3.2.36_54395", "x86_64"));
        assert!(PackageValidator::validate(valid.path(), &artifact).is_ok());

        let unadorned_version = temporary_file(&rpm_package("3.2.36", "x86_64"));
        assert!(PackageValidator::validate(unadorned_version.path(), &artifact).is_ok());

        let wrong_version = temporary_file(&rpm_package("3.2.35_54395", "x86_64"));
        assert!(matches!(
            PackageValidator::validate(wrong_version.path(), &artifact),
            Err(SourceError::InvalidPackage {
                reason: "RPM version does not match the discovered version"
            })
        ));

        let invalid_build_id = temporary_file(&rpm_package("3.2.36_rc", "x86_64"));
        assert!(matches!(
            PackageValidator::validate(invalid_build_id.path(), &artifact),
            Err(SourceError::InvalidPackage {
                reason: "RPM version does not match the discovered version"
            })
        ));

        let wrong_architecture = temporary_file(&rpm_package("3.2.36", "aarch64"));
        assert!(matches!(
            PackageValidator::validate(wrong_architecture.path(), &artifact),
            Err(SourceError::InvalidPackage {
                reason: "RPM architecture does not match the discovered architecture"
            })
        ));
    }
}
