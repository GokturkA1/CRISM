//! Integration tests for `crism-servicing` using real `OfflineHiveStore`,
//! temp image directories, and WIM-based `.ppkg` containers built via `crism-wim`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crism_hive::{hive_relative_path, OfflineHiveStore, RegfHive};
use crism_servicing::features::{CBS_FEATURES_KEY, CBS_ROOT_KEY};
use crism_servicing::pending_xml::SESSION_MANAGER_KEY;
use crism_servicing::{
    AppxAddOptions, AppxStoreManager, CbsInstallState, DismInstallState, DriverStoreManager,
    FeatureManager, InfParser, IntlManager, PendingXmlWriter, PoqOp, PpkgHandler, ServicingOutcome,
    StubPackageOption,
};
use crism_types::error::{HRESULT_CYCLIC_DEPENDENCY, HRESULT_FEATURE_NOT_FOUND};
use crism_types::{
    CrismError, ErrorCategory, Guid, HiveName, HiveStore, NoopSignatureVerifier, RegValue, Result,
    SignatureVerifier, VerifyStatus,
};
use crism_wim::{
    DirEntry, MetadataStream, SecurityBlock, WimCompression, WimWriter, FILE_ATTR_DIRECTORY,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_image_dir(tag: &str) -> Result<PathBuf> {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "crism-servicing-test-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("Windows/System32/config"))?;
    for (name, label) in [
        (HiveName::Software, "SOFTWARE"),
        (HiveName::System, "SYSTEM"),
        (HiveName::Drivers, "DRIVERS"),
        (HiveName::Default, "DEFAULT"),
    ] {
        let mut h = RegfHive::create_empty(label, "ROOT")?;
        let path = dir.join(hive_relative_path(name));
        fs::write(path, h.prepare_commit_bytes()?)?;
    }
    Ok(dir)
}

struct RejectingVerifier;

impl SignatureVerifier for RejectingVerifier {
    fn verify_ffu_catalog(&self, _c: &[u8], _h: &[u8]) -> Result<VerifyStatus> {
        Err(CrismError::access_denied("rejected FFU catalog"))
    }
    fn verify_driver_catalog(&self, _c: &[u8], _inf: &Path) -> Result<VerifyStatus> {
        Err(CrismError::access_denied("rejected unsigned driver"))
    }
    fn verify_package_signature(&self, _pkg: &Path) -> Result<VerifyStatus> {
        Err(CrismError::access_denied("rejected package"))
    }
}

#[test]
fn pending_xml_all_14_poq_primitives_escaping_and_setup_execute() -> Result<()> {
    let dir = temp_image_dir("pending-xml")?;
    let mut store = OfflineHiveStore::new(&dir);
    let sys_h = store.open_hive(HiveName::System)?;

    let mut pending = PendingXmlWriter::new();
    pending.push(PoqOp::BeginTransaction {
        transaction_id: "tx-1&<\"'>".into(),
        flags: Some(1),
    });
    pending.push(PoqOp::CreateFile {
        path: r"\??\C:\Windows\a&b.txt".into(),
        flags: None,
        disposition: Some("create".into()),
        security_descriptor: Some("O:SYG:SY".into()),
    });
    pending.push(PoqOp::DeleteFile {
        path: r"\??\C:\Windows\old.tmp".into(),
        flags: Some(0),
    });
    pending.push(PoqOp::MoveFile {
        source: "src".into(),
        destination: "dst".into(),
        flags: None,
    });
    pending.push(PoqOp::CopyFile {
        source: "a".into(),
        destination: "b".into(),
        flags: Some(2),
    });
    pending.push(PoqOp::HardlinkFile {
        source: "h1".into(),
        destination: "h2".into(),
        flags: None,
    });
    pending.push(PoqOp::SetFileInformation {
        path: "f".into(),
        flags: Some(0),
        end_of_file: Some(4096),
    });
    pending.push(PoqOp::FlushFileBuffers {
        path: "f".into(),
        flags: None,
    });
    pending.push(PoqOp::SetFileSecurity {
        path: "f".into(),
        security_descriptor: "D:P".into(),
    });
    pending.push(PoqOp::CreateKey {
        path: r"\Registry\Machine\SOFTWARE\Test".into(),
        flags: None,
        disposition: None,
        security_descriptor: None,
    });
    pending.push(PoqOp::DeleteKey {
        path: r"\Registry\Machine\SOFTWARE\Old".into(),
        flags: None,
    });
    pending.push(PoqOp::SetKeyValue {
        path: r"\Registry\Machine\SOFTWARE\Test".into(),
        name: "k<1>".into(),
        value_type: "REG_SZ".into(),
        value: "v\"&'2".into(),
    });
    pending.push(PoqOp::DeleteKeyValue {
        path: r"\Registry\Machine\SOFTWARE\Test".into(),
        name: "obsolete".into(),
    });
    pending.push(PoqOp::SetKeySecurity {
        path: r"\Registry\Machine\SOFTWARE\Test".into(),
        flags: Some(0),
        security_descriptor: "O:BAG:BA".into(),
    });
    pending.push(PoqOp::Checkpoint);

    let xml_path = pending.write_to_image(&dir)?;
    let xml = fs::read_to_string(&xml_path)?;
    for tag in [
        "<PendingTransaction Version=\"3.1\">",
        "<POQ postAction=\"reboot\">",
        "<BeginTransaction ",
        "<CreateFile ",
        "<DeleteFile ",
        "<MoveFile ",
        "<CopyFile ",
        "<HardlinkFile ",
        "<SetFileInformation ",
        "<FlushFileBuffers ",
        "<SetFileSecurity ",
        "<CreateKey ",
        "<DeleteKey ",
        "<SetKeyValue ",
        "<DeleteKeyValue ",
        "<SetKeySecurity ",
        "<Checkpoint />",
    ] {
        assert!(xml.contains(tag), "missing tag {tag} in pending.xml");
    }
    assert!(xml.contains("tx-1&amp;&lt;&quot;&apos;&gt;"));
    assert!(xml.contains("a&amp;b.txt"));
    assert!(xml.contains("k&lt;1&gt;"));
    assert!(xml.contains("v&quot;&amp;&apos;2"));

    pending.register_setup_execute(&mut store, sys_h)?;
    pending.register_setup_execute(&mut store, sys_h)?; // idempotent
    store.commit_all()?;

    let reopened = OfflineHiveStore::open_read_only(&dir);
    let _ = reopened;
    let sys_check = RegfHive::open(dir.join(hive_relative_path(HiveName::System)), "SYSTEM")?;
    assert_eq!(
        sys_check.get_value(SESSION_MANAGER_KEY, "SetupExecute")?,
        Some(RegValue::MultiString(vec!["poqexec.exe".into()]))
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn features_states_all_chain_cycles_missing_removed_and_custom_action() -> Result<()> {
    // Full CbsInstallState <-> DismInstallState mapping sanity check.
    let pairs = [
        (
            -19,
            CbsInstallState::PartiallyInstalled,
            DismInstallState::PartiallyInstalled,
        ),
        (-18, CbsInstallState::Cancel, DismInstallState::Unknown),
        (
            -17,
            CbsInstallState::Superseded,
            DismInstallState::Superseded,
        ),
        (-16, CbsInstallState::Default, DismInstallState::Unknown),
        (
            -8,
            CbsInstallState::InvalidPermanent,
            DismInstallState::Unknown,
        ),
        (
            -7,
            CbsInstallState::InvalidInstalled,
            DismInstallState::Unknown,
        ),
        (
            -4,
            CbsInstallState::InvalidStaged,
            DismInstallState::Unknown,
        ),
        (
            -2,
            CbsInstallState::InvalidResolved,
            DismInstallState::Unknown,
        ),
        (0, CbsInstallState::Absent, DismInstallState::NotPresent),
        (1, CbsInstallState::Resolving, DismInstallState::Staging),
        (2, CbsInstallState::Resolved, DismInstallState::Staged),
        (3, CbsInstallState::Staging, DismInstallState::Staging),
        (4, CbsInstallState::Staged, DismInstallState::Staged),
        (
            5,
            CbsInstallState::UninstallRequested,
            DismInstallState::UninstallRequested,
        ),
        (
            6,
            CbsInstallState::InstallRequested,
            DismInstallState::InstallRequested,
        ),
        (7, CbsInstallState::Installed, DismInstallState::Installed),
        (8, CbsInstallState::Permanent, DismInstallState::Installed),
    ];
    for (raw, cbs, dism) in pairs {
        let parsed = CbsInstallState::from_i32(raw)?;
        assert_eq!(parsed, cbs);
        assert_eq!(parsed.to_dism_state(), dism);
    }

    let dir = temp_image_dir("features")?;
    let mut store = OfflineHiveStore::new(&dir);
    let sw = store.open_hive(HiveName::Software)?;

    let seed = |s: &mut OfflineHiveStore,
                name: &str,
                state: i32,
                parents: &[&str],
                present: bool,
                custom: bool|
     -> Result<()> {
        let k = format!(r"{CBS_FEATURES_KEY}\{name}");
        s.set_value(sw, &k, "CurrentState", RegValue::Dword(state as u32))?;
        s.set_value(
            sw,
            &k,
            "Parents",
            RegValue::MultiString(parents.iter().map(|p| (*p).to_string()).collect()),
        )?;
        s.set_value(
            sw,
            &k,
            "PayloadPresent",
            RegValue::Dword(u32::from(present)),
        )?;
        s.set_value(
            sw,
            &k,
            "RequiresCustomAction",
            RegValue::Dword(u32::from(custom)),
        )?;
        Ok(())
    };

    seed(&mut store, "ParentF", 4, &[], true, false)?;
    seed(&mut store, "ChildF", 4, &["ParentF"], true, false)?;
    seed(&mut store, "CycA", 4, &["CycB"], true, false)?;
    seed(&mut store, "CycB", 4, &["CycA"], true, false)?;
    seed(&mut store, "RemovedF", 0, &[], false, false)?;
    seed(&mut store, "CustomF", 4, &[], true, true)?;

    let mut pending = PendingXmlWriter::new();

    // Missing feature -> FeatureNotFound (0x800F_080C).
    let missing_err = FeatureManager::get_feature_info(&store, sw, "DoesNotExist").err();
    assert_eq!(
        missing_err.as_ref().map(|e| e.category()),
        Some(ErrorCategory::FeatureNotFound)
    );
    assert_eq!(
        missing_err.as_ref().and_then(|e| e.hresult()),
        Some(HRESULT_FEATURE_NOT_FOUND)
    );

    // Cyclic dependency -> CyclicDependency (0x800F_081F).
    let cyc_err =
        FeatureManager::enable_feature(&mut store, sw, "CycA", true, None, &mut pending).err();
    assert_eq!(
        cyc_err.as_ref().map(|e| e.category()),
        Some(ErrorCategory::CyclicDependency)
    );
    assert_eq!(
        cyc_err.as_ref().and_then(|e| e.hresult()),
        Some(HRESULT_CYCLIC_DEPENDENCY)
    );

    // Removed payload without source -> error.
    assert!(
        FeatureManager::enable_feature(&mut store, sw, "RemovedF", false, None, &mut pending)
            .is_err()
    );

    // Enable ChildF with --all enables ParentF and ChildF.
    let res = FeatureManager::enable_feature(&mut store, sw, "ChildF", true, None, &mut pending)?;
    assert_eq!(res.dism_exit_code(), 0);
    assert!(FeatureManager::get_feature_info(&store, sw, "ParentF")?
        .cbs_state
        .is_enabled());
    assert!(FeatureManager::get_feature_info(&store, sw, "ChildF")?
        .cbs_state
        .is_enabled());

    // Disabling ParentF while ChildF is enabled must fail.
    assert!(
        FeatureManager::disable_feature(&mut store, sw, "ParentF", false, &mut pending).is_err()
    );

    // Custom action feature stages pending.xml op and returns 3010.
    let custom_out =
        FeatureManager::enable_feature(&mut store, sw, "CustomF", false, None, &mut pending)?;
    assert_eq!(custom_out.dism_exit_code(), 3010);
    assert_eq!(custom_out.category(), ErrorCategory::SuccessPendingReboot);
    assert_eq!(
        store.get_value(sw, CBS_ROOT_KEY, "ReservesRebootPending")?,
        Some(RegValue::Dword(1))
    );
    assert!(!pending.is_empty());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn inf_and_driver_store_normal_boot_critical_coinstaller_and_verifier() -> Result<()> {
    let dir = temp_image_dir("drivers")?;
    let src_dir = dir.join("src_drv");
    fs::create_dir_all(&src_dir)?;

    // 1. UTF-16LE BOM boot-critical driver INF.
    let boot_inf_text = "\
[Version]\r\n\
Signature=\"$WINDOWS NT$\"\r\n\
Class=SCSIAdapter\r\n\
ClassGuid={4D36E97B-E325-11CE-BFC1-08002BE10318}\r\n\
Provider=%Mfg%\r\n\
DriverVer=01/02/2026,1.2.3.4\r\n\
CatalogFile=bootdrv.cat\r\n\
\r\n\
[Manufacturer]\r\n\
%Mfg%=Models,NTamd64\r\n\
\r\n\
[Models.NTamd64]\r\n\
Boot Dev=InstallDev,PCI\\VEN_1234&DEV_5678\r\n\
\r\n\
[SourceDisksFiles]\r\n\
bootdrv.sys=1\r\n\
\r\n\
[InstallDev.NTamd64.Services]\r\n\
AddService=BootDrv,2,BootDrvSvc\r\n\
\r\n\
[BootDrvSvc]\r\n\
ServiceType=1\r\n\
StartType=0\r\n\
ErrorControl=1\r\n\
ServiceBinary=%12%\\bootdrv.sys\r\n\
LoadOrderGroup=SCSI miniport\r\n\
\r\n\
[Strings]\r\n\
Mfg=\"Crism Labs\"\r\n";

    let mut utf16_bytes = vec![0xFF, 0xFE];
    for u in boot_inf_text.encode_utf16() {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    let boot_inf_path = src_dir.join("bootdrv.inf");
    fs::write(&boot_inf_path, &utf16_bytes)?;
    fs::write(src_dir.join("bootdrv.sys"), b"FAKE-SYS-BINARY")?;
    fs::write(src_dir.join("bootdrv.cat"), b"FAKE-CAT")?;

    // Quick parser check on UTF-16LE BOM.
    let parsed_boot = InfParser::parse_bytes(&utf16_bytes, "amd64")?;
    assert_eq!(parsed_boot.provider, "Crism Labs");
    assert!(parsed_boot.services[0].is_boot_critical());

    // 2. UTF-8 driver INF declaring a co-installer.
    let co_inf_text = "\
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
HKR,,CoInstallers32,0x00010000,\"co.dll,CoEntry\"\n";
    let co_inf_path = src_dir.join("codrv.inf");
    fs::write(&co_inf_path, co_inf_text)?;
    fs::write(src_dir.join("co.dll"), b"FAKE-CO-DLL")?;

    let mut store = OfflineHiveStore::new(&dir);
    let drv_h = store.open_hive(HiveName::Drivers)?;
    let sys_h = store.open_hive(HiveName::System)?;
    let mgr = DriverStoreManager::new(&dir, "amd64");
    let mut pending = PendingXmlWriter::new();

    // Rejecting verifier blocks unsigned install when force_unsigned == false.
    assert!(mgr
        .add_driver(
            &mut store,
            drv_h,
            sys_h,
            &boot_inf_path,
            false,
            &RejectingVerifier,
            &mut pending
        )
        .is_err());

    // Install boot-critical driver -> oem0.inf + drivers\bootdrv.sys reflection + Services\BootDrv.
    let (rec0, out0) = mgr.add_driver(
        &mut store,
        drv_h,
        sys_h,
        &boot_inf_path,
        false,
        &NoopSignatureVerifier,
        &mut pending,
    )?;
    assert_eq!(rec0.published_name, "oem0.inf");
    assert_eq!(out0.dism_exit_code(), 0);
    assert!(dir.join("Windows/System32/drivers/bootdrv.sys").exists());
    assert_eq!(
        store.get_value(sys_h, r"ControlSet001\Services\BootDrv", "Start")?,
        Some(RegValue::Dword(0))
    );
    assert_eq!(
        store.get_value(sys_h, r"ControlSet001\Services\BootDrv", "Type")?,
        Some(RegValue::Dword(1))
    );

    // Install co-installer driver -> oem1.inf + pending.xml deferral (3010).
    let (rec1, out1) = mgr.add_driver(
        &mut store,
        drv_h,
        sys_h,
        &co_inf_path,
        true,
        &NoopSignatureVerifier,
        &mut pending,
    )?;
    assert_eq!(rec1.published_name, "oem1.inf");
    assert_eq!(out1.dism_exit_code(), 3010);
    assert!(matches!(out1, ServicingOutcome::PendingReboot { .. }));
    assert_eq!(mgr.get_drivers(&store, drv_h)?.len(), 2);

    // Export and remove.
    let export_dir = dir.join("exported");
    let exported = mgr.export_drivers(&store, drv_h, &export_dir)?;
    assert_eq!(exported.len(), 2);

    mgr.remove_driver(&mut store, drv_h, "oem1.inf")?;
    assert_eq!(mgr.get_drivers(&store, drv_h)?.len(), 1);
    assert!(!dir.join("Windows/INF/oem1.inf").exists());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn appx_add_get_data_remove_deprovisioned_and_optimize() -> Result<()> {
    let dir = temp_image_dir("appx")?;
    let mut store = OfflineHiveStore::new(&dir);
    let sw = store.open_hive(HiveName::Software)?;
    let mgr = AppxStoreManager::new(&dir);
    let mut pending = PendingXmlWriter::new();

    let shared_payload = vec![0x55u8; 2048];
    let mut files_a = BTreeMap::new();
    files_a.insert("shared.bin".into(), shared_payload.clone());
    files_a.insert("AppxManifest.xml".into(), b"<Package/>".to_vec());

    let full_a = "Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe".to_string();
    let fam_a = "Contoso.App_8wekyb3d8bbwe".to_string();
    mgr.add_provisioned_package(
        &mut store,
        sw,
        &AppxAddOptions {
            full_name: full_a.clone(),
            family_name: fam_a.clone(),
            files: files_a,
            dependency_packages: vec!["Microsoft.VCLibs_14.0".into()],
            license_path: None,
            skip_license: true,
            custom_data: None,
            regions: Some("US;TR".into()),
            stub_option: StubPackageOption::InstallFull,
        },
        &NoopSignatureVerifier,
        &mut pending,
    )?;

    let mut files_b = BTreeMap::new();
    files_b.insert("shared.bin".into(), shared_payload);
    mgr.add_provisioned_package(
        &mut store,
        sw,
        &AppxAddOptions {
            full_name: "Contoso.App2_1.0.0.0_x64__8wekyb3d8bbwe".into(),
            family_name: "Contoso.App2_8wekyb3d8bbwe".into(),
            files: files_b,
            dependency_packages: Vec::new(),
            license_path: None,
            skip_license: true,
            custom_data: None,
            regions: None,
            stub_option: StubPackageOption::InstallStub,
        },
        &NoopSignatureVerifier,
        &mut pending,
    )?;

    assert_eq!(mgr.get_provisioned_packages(&store, sw)?.len(), 2);
    mgr.set_provisioned_data_file(&store, sw, &full_a, b"OEM-DATA")?;
    assert_eq!(
        fs::read(dir.join(format!("Program Files/WindowsApps/{full_a}/CustomData.bin")))?,
        b"OEM-DATA"
    );

    let opt = mgr.optimize_provisioned_packages()?;
    assert_eq!(opt.duplicate_files, 1);
    assert_eq!(opt.reclaimable_bytes, 2048);

    // Removing writes Deprovisioned\<FamilyName>.
    mgr.remove_provisioned_package(&mut store, sw, &full_a)?;
    assert_eq!(mgr.get_provisioned_packages(&store, sw)?.len(), 1);
    let deprov_key =
        format!(r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Deprovisioned\{fam_a}");
    assert_eq!(
        store.get_value(sw, &deprov_key, "RemovedPackage")?,
        Some(RegValue::String(full_a))
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn ppkg_wim_container_extraction_command_deferral_and_zip_rejection() -> Result<()> {
    let dir = temp_image_dir("ppkg")?;
    let ppkg_path = dir.join("provision.ppkg");
    let fake_zip = dir.join("fake.ppkg");
    fs::write(&fake_zip, b"PK\x03\x04not-a-wim")?;

    // Non-WIM / ZIP must fail with BadFormat (11).
    let bad = PpkgHandler::get_provisioning_package_info(&fake_zip).err();
    assert_eq!(
        bad.as_ref().map(|e| e.category()),
        Some(ErrorCategory::BadFormat)
    );
    assert_eq!(bad.as_ref().map(|e| e.dism_exit_code()), Some(11));

    // Build a synthetic WIM-backed `.ppkg` containing XML with a deferred command.
    let xml_payload = br#"<Customizations><Common><CommandLine>setup.exe /quiet</CommandLine></Common></Customizations>"#.to_vec();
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

    let mut pending = PendingXmlWriter::new();
    let (info, placed, outcome) =
        PpkgHandler::add_provisioning_package(&ppkg_path, &dir, &mut pending)?;
    assert_eq!(info.deferred_commands, vec!["setup.exe /quiet".to_string()]);
    assert!(placed.exists());
    assert!(dir
        .join("Recovery/Customizations/provision/Customizations.xml")
        .exists());
    assert_eq!(outcome.dism_exit_code(), 3010);
    assert!(!pending.is_empty());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn intl_settings_roundtrip_and_hive_commit() -> Result<()> {
    let dir = temp_image_dir("intl")?;
    let mut store = OfflineHiveStore::new(&dir);
    let sys = store.open_hive(HiveName::System)?;
    let def = store.open_hive(HiveName::Default)?;

    IntlManager::set_all_intl(&mut store, sys, def, "tr-TR")?;
    IntlManager::set_ui_lang_fallback(&mut store, sys, "en-US")?;
    IntlManager::set_input_locale(&mut store, def, &["041f:0000041f", "0409:00000409"])?;
    IntlManager::set_time_zone(&mut store, sys, "Turkey Standard Time")?;
    store.commit_all()?;

    let mut reopened = OfflineHiveStore::open_read_only(&dir);
    let sys2 = reopened.open_hive(HiveName::System)?;
    let def2 = reopened.open_hive(HiveName::Default)?;
    let settings = IntlManager::get_intl(&reopened, sys2, def2)?;
    assert_eq!(settings.sys_locale.as_deref(), Some("tr-TR"));
    assert_eq!(settings.ui_language.as_deref(), Some("tr-TR"));
    assert_eq!(settings.ui_language_fallback.as_deref(), Some("en-US"));
    assert_eq!(settings.user_locale.as_deref(), Some("tr-TR"));
    assert_eq!(settings.time_zone.as_deref(), Some("Turkey Standard Time"));
    assert_eq!(
        settings.input_locales,
        vec!["041f:0000041f".to_string(), "0409:00000409".to_string()]
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn m7_hardenings_reject_appx_verifier_and_traversal_segments() -> Result<()> {
    let dir = temp_image_dir("m7-hardening")?;
    let mut store = OfflineHiveStore::new(&dir);
    let sw = store.open_hive(HiveName::Software)?;
    let drv = store.open_hive(HiveName::Drivers)?;
    let mut pending = PendingXmlWriter::new();

    // 1. Rejecting SignatureVerifier blocks AppX provisioning.
    let appx = AppxStoreManager::new(&dir);
    let err = appx
        .add_provisioned_package(
            &mut store,
            sw,
            &AppxAddOptions {
                full_name: "Contoso.Bad_1.0.0.0_x64__8wekyb3d8bbwe".into(),
                family_name: "Contoso.Bad_8wekyb3d8bbwe".into(),
                files: BTreeMap::new(),
                dependency_packages: Vec::new(),
                license_path: None,
                skip_license: true,
                custom_data: None,
                regions: None,
                stub_option: StubPackageOption::InstallFull,
            },
            &RejectingVerifier,
            &mut pending,
        )
        .err();
    assert_eq!(
        err.as_ref().map(|e| e.category()),
        Some(ErrorCategory::AccessDenied)
    );

    // 2. Single-segment validation rejects path traversal on AppX full_name and driver remove.
    assert!(appx
        .add_provisioned_package(
            &mut store,
            sw,
            &AppxAddOptions {
                full_name: "../escape".into(),
                family_name: "escape".into(),
                files: BTreeMap::new(),
                dependency_packages: Vec::new(),
                license_path: None,
                skip_license: true,
                custom_data: None,
                regions: None,
                stub_option: StubPackageOption::InstallFull,
            },
            &NoopSignatureVerifier,
            &mut pending,
        )
        .is_err());

    let drv_mgr = DriverStoreManager::new(&dir, "amd64");
    for bad_oem in ["../oem0.inf", "sub/oem0.inf", "sub\\oem0.inf", ".."] {
        let e = drv_mgr.remove_driver(&mut store, drv, bad_oem).err();
        assert_eq!(
            e.as_ref().map(|x| x.category()),
            Some(ErrorCategory::InvalidArgument)
        );
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
