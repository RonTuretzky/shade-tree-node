fn main() {
    // Propagates the ESP-IDF build environment (link args, cfgs) from esp-idf-sys.
    embuild::espidf::sysenv::output();
    // The console's port is an sdkconfig choice that differs per chip (see platform.rs);
    // esp-idf-sys sets the cfg of whichever was chosen.
    println!("cargo::rustc-check-cfg=cfg(esp_idf_esp_console_uart)");
    println!("cargo::rustc-check-cfg=cfg(esp_idf_esp_console_usb_serial_jtag)");
    // AES through DMA (the S3): its driver can fail after changing the data (node.rs).
    println!("cargo::rustc-check-cfg=cfg(esp_idf_soc_aes_support_dma)");
    // The multicell build checks that it got its component and its board sdkconfig (main.rs).
    // Declared for every build: rustc checks cfg names even under a disabled feature.
    for cfg in [
        "esp_idf_comp_ksj_timer_enabled",
        "esp_idf_bt_nimble_enabled",
        "esp_idf_comp_shadenet_multicell_enabled",
        "esp_idf_spiram",
        "esp_idf_lwip_ppp_support",
        "esp_idf_esp_netif_set_dns_per_default_netif",
    ] {
        println!("cargo::rustc-check-cfg=cfg({cfg})");
    }

    // Make the cargo profile visible to the firmware so benchmark logs identify their build.
    // OUT_DIR is <target>/<triple>/<profile>/build/<pkg>-<hash>/out.
    let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let profile = out_dir
        .ancestors()
        .nth(3)
        .and_then(|dir| dir.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=FW_PROFILE={profile}");
    println!(
        "cargo:rustc-env=FW_OPT_LEVEL={}",
        std::env::var("OPT_LEVEL").unwrap_or_default()
    );
}
