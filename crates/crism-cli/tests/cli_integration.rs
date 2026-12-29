//! End-to-end CLI integration tests exercising the compiled `crism` binary.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use crism_hive::{hive_relative_path, RegfHive};
use crism_types::{ErrorCategory, HiveName, RegValue, Result};
use serde_json::Value;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_crism"))
}

fn run(args: &[&str]) -> std::io::Result<Output> {
    bin().args(args).output()
}

fn sample_wim_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/base/sample.wim")
}

fn temp_image_dir(tag: &str) -> Result<PathBuf> {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("crism-cli-test-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("Windows/System32/config"))?;
    for (name, label) in [
        (HiveName::Software, "SOFTWARE"),
        (HiveName::System, "SYSTEM"),
        (HiveName::Drivers, "DRIVERS"),
        (HiveName::Default, "DEFAULT"),
    ] {
        let mut h = RegfHive::create_empty(label, "ROOT")?;
        if name == HiveName::Software {
            let k = r"Microsoft\Windows\CurrentVersion\Component Based Servicing\Features\CustomF";
            h.set_value(k, "CurrentState", &RegValue::Dword(4))?;
            h.set_value(k, "PayloadPresent", &RegValue::Dword(1))?;
            h.set_value(k, "RequiresCustomAction", &RegValue::Dword(1))?;
        }
        let path = dir.join(hive_relative_path(name));
        fs::write(path, h.prepare_commit_bytes()?)?;
    }
    Ok(dir)
}

#[test]
fn help_and_version_use_original_crism_branding() -> std::io::Result<()> {
    let help = run(&["--help"])?;
    assert_eq!(help.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("crism"));
    assert!(stdout.contains("image"));
    assert!(!stdout.contains("Deployment Image Servicing and Management"));

    let ver = run(&["--version"])?;
    assert_eq!(ver.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver.stdout).contains("crism 0.1.0"));
    Ok(())
}

#[test]
fn sample_wim_info_list_and_dism_aliases() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let wim = sample_wim_path();
    let wim_str = wim.to_string_lossy();

    let info = run(&[
        "image",
        "info",
        "--file",
        &wim_str,
        "--output-format",
        "json",
    ])?;
    assert_eq!(info.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&info.stdout)?;
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["dism_exit_code"], 0);
    assert_eq!(parsed["posix_exit_code"], 0);
    assert_eq!(parsed["data"]["image_count"], 1);

    let list = run(&[
        "image",
        "list",
        "--file",
        &wim_str,
        "--index",
        "1",
        "--output-format",
        "table",
    ])?;
    assert_eq!(list.status.code(), Some(0));
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(list_out.contains("alpha.txt"));
    assert!(list_out.contains("beta_link.txt"));
    assert!(list_out.contains("gamma.bin"));
    assert!(list_out.contains("empty_dir"));

    #[cfg(feature = "dism-aliases")]
    {
        let img_arg = format!("/ImageFile:{wim_str}");
        let dism = run(&["/Get-ImageInfo", &img_arg, "/Format:List"])?;
        assert_eq!(dism.status.code(), Some(0));
        let out = String::from_utf8_lossy(&dism.stdout);
        assert!(out.contains("Images       : 1"));
    }
    Ok(())
}

#[test]
fn exit_codes_mutual_exclusions_and_out_of_scope_commands() -> std::io::Result<()> {
    // Out-of-scope / Online -> 50.
    assert_eq!(run(&["--online"])?.status.code(), Some(50));
    #[cfg(feature = "dism-aliases")]
    {
        assert_eq!(run(&["/Online", "/Get-Features"])?.status.code(), Some(50));
        assert_eq!(run(&["/Enumerate-RRMPs"])?.status.code(), Some(50));
        assert_eq!(
            run(&["/Add-Package", "/PackagePath:x.cab"])?.status.code(),
            Some(50)
        );
        assert_eq!(run(&["/WinCs"])?.status.code(), Some(50));
    }

    // Mutual exclusions -> 87.
    assert_eq!(
        run(&["image", "info", "--file", "a.wim", "--index", "1", "--name", "Foo"])?
            .status
            .code(),
        Some(87)
    );
    assert_eq!(
        run(&[
            "image",
            "unmount",
            "--mount-dir",
            "m",
            "--commit",
            "--discard"
        ])?
        .status
        .code(),
        Some(87)
    );
    assert_eq!(
        run(&["appx", "add", "--license-path", "a", "--skip-license"])?
            .status
            .code(),
        Some(87)
    );
    assert_eq!(
        run(&["feature", "list", "--image", "dir", "--online"])?
            .status
            .code(),
        Some(87)
    );
    assert_eq!(
        run(&["image", "capture", "--file", "out.wim"])?
            .status
            .code(),
        Some(87)
    );

    // Missing file -> 2.
    assert_eq!(
        run(&["image", "info", "--file", "nonexistent_crism_test.wim"])?
            .status
            .code(),
        Some(2)
    );
    Ok(())
}

#[test]
fn json_error_report_includes_dism_and_posix_codes(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let out = run(&[
        "image",
        "info",
        "--file",
        "nonexistent_crism_test.wim",
        "--output-format",
        "json",
    ])?;
    assert_eq!(out.status.code(), Some(2));
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["status"], "error");
    assert_eq!(parsed["category"], "file_not_found");
    assert_eq!(
        parsed["dism_exit_code"],
        ErrorCategory::FileNotFound.dism_exit_code()
    );
    assert_eq!(
        parsed["posix_exit_code"],
        ErrorCategory::FileNotFound.posix_exit_code()
    );
    Ok(())
}

#[test]
fn end_to_end_offline_image_intl_and_feature_pending_reboot(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = temp_image_dir("e2e")?;
    let img_str = dir.to_string_lossy().into_owned();

    // Intl set & get JSON.
    let set_out = run(&[
        "intl",
        "set",
        "--image",
        &img_str,
        "--all-intl",
        "tr-TR",
        "--time-zone",
        "Turkey Standard Time",
    ])?;
    assert_eq!(set_out.status.code(), Some(0));

    let get_out = run(&[
        "intl",
        "get",
        "--image",
        &img_str,
        "--output-format",
        "json",
    ])?;
    assert_eq!(get_out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&get_out.stdout)?;
    assert_eq!(parsed["data"]["ui_language"], "tr-TR");
    assert_eq!(parsed["data"]["time_zone"], "Turkey Standard Time");

    // Feature list & enable custom-action feature -> 3010 (Windows) / 117 (POSIX).
    let list_out = run(&[
        "feature",
        "list",
        "--image",
        &img_str,
        "--output-format",
        "json",
    ])?;
    assert_eq!(list_out.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&list_out.stdout)?;
    assert_eq!(list_json["data"][0]["name"], "CustomF");

    let en_out = run(&[
        "feature",
        "enable",
        "--image",
        &img_str,
        "--feature-name",
        "CustomF",
        "--output-format",
        "json",
    ])?;
    let expected_code = if cfg!(windows) { 3010 } else { 117 };
    assert_eq!(en_out.status.code(), Some(expected_code));
    let en_json: Value = serde_json::from_slice(&en_out.stdout)?;
    assert_eq!(en_json["dism_exit_code"], 3010);
    assert_eq!(en_json["posix_exit_code"], 117);
    assert!(dir.join("Windows/WinSxS/pending.xml").exists());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn driver_coinstaller_and_ppkg_merge_pending_xml_and_register_setup_execute(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use crism_core::wim::header::WimCompression;
    use crism_core::wim::metadata::{DirEntry, MetadataStream, SecurityBlock, FILE_ATTR_DIRECTORY};
    use crism_core::wim::WimWriter;
    use crism_types::{Guid, HiveStore};

    let dir = temp_image_dir("pending_merge")?;
    let img_str = dir.to_string_lossy().into_owned();
    let src = dir.join("inputs");
    fs::create_dir_all(&src)?;

    // 1. Co-installer driver INF -> defers to pending.xml and registers SetupExecute.
    let co_inf = src.join("codrv.inf");
    fs::write(
        &co_inf,
        "\
[Version]\n\
Signature=\"$WINDOWS NT$\"\n\
Class=Net\n\
ClassGuid={4D36E972-E325-11CE-BFC1-08002BE10318}\n\
Provider=\"TestCo\"\n\
DriverVer=03/04/2026,2.0.0.0\n\
\n\
[Manufacturer]\n\
TestCo=Models,NTamd64\n\
\n\
[Models.NTamd64]\n\
Co Dev=CoInstall,PCI\\VEN_AAAA&DEV_BBBB\n\
\n\
[SourceDisksFiles]\n\
co.dll=1\n\
\n\
[CoInstall.NTamd64.CoInstallers]\n\
AddReg=CoReg\n\
\n\
[CoReg]\n\
HKR,,CoInstallers32,0x00010000,\"co.dll,CoEntry\"\n",
    )?;
    fs::write(src.join("co.dll"), b"FAKE-CO-DLL")?;

    let expected_code = if cfg!(windows) { 3010 } else { 117 };
    let drv_out = run(&[
        "driver",
        "add",
        "--image",
        &img_str,
        "--driver",
        &co_inf.to_string_lossy(),
        "--force-unsigned",
        "--output-format",
        "json",
    ])?;
    assert_eq!(drv_out.status.code(), Some(expected_code));

    // 2. WIM-backed `.ppkg` containing a deferred command -> merges into pending.xml.
    let ppkg_path = src.join("prov.ppkg");
    let xml_payload =
        br#"<Customizations><Common><CommandLine>setup.exe /quiet</CommandLine></Common></Customizations>"#
            .to_vec();
    let guid: Guid = "ABCDEF01-2345-6789-ABCD-EF0123456789".parse()?;
    let mut writer = WimWriter::new(WimCompression::None, 0, guid);
    let h_xml = writer.add_resource(xml_payload);
    writer.add_image(MetadataStream {
        security_block: SecurityBlock::default(),
        root: DirEntry {
            attributes: FILE_ATTR_DIRECTORY,
            children: vec![DirEntry {
                file_name: "Customizations.xml".into(),
                attributes: 0x20,
                hash: h_xml,
                ..DirEntry::default()
            }],
            ..DirEntry::default()
        },
    });
    writer.write_to_path(&ppkg_path)?;

    let ppkg_out = run(&[
        "ppkg",
        "add",
        "--image",
        &img_str,
        "--package-path",
        &ppkg_path.to_string_lossy(),
        "--output-format",
        "json",
    ])?;
    assert_eq!(ppkg_out.status.code(), Some(expected_code));

    // Both deferred entries must survive in merged pending.xml.
    let pending_xml = fs::read_to_string(dir.join("Windows/WinSxS/pending.xml"))?;
    assert!(pending_xml.contains("co-installer"), "driver note missing");
    assert!(
        pending_xml.contains("setup.exe /quiet"),
        "ppkg command missing"
    );

    // SYSTEM hive SetupExecute must include poqexec.exe (without duplication).
    let mut store = crism_hive::OfflineHiveStore::open_read_only(&dir);
    let sys = store.open_hive(HiveName::System)?;
    let setup_exec = store.get_value(
        sys,
        r"ControlSet001\Control\Session Manager",
        "SetupExecute",
    )?;
    assert_eq!(
        setup_exec,
        Some(RegValue::MultiString(vec!["poqexec.exe".to_string()]))
    );

    // Corrupt existing pending.xml must fail with BadFormat (11), not silently overwrite.
    fs::write(dir.join("Windows/WinSxS/pending.xml"), "<broken")?;
    let bad_out = run(&[
        "ppkg",
        "add",
        "--image",
        &img_str,
        "--package-path",
        &ppkg_path.to_string_lossy(),
        "--output-format",
        "json",
    ])?;
    assert_eq!(bad_out.status.code(), Some(11));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
