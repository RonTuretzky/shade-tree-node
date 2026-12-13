//! The BLE host runs on its own ESP-IDF task. The only entry from an operator
//! console is the local KEY command. No lane, setup or network command can arm it.
#[cfg(not(all(esp_idf_comp_ksj_timer_enabled, esp_idf_bt_nimble_enabled)))]
compile_error!("ksj-timer requires the Bluetooth component and sdkconfig from tools/build-ksj.sh");

extern "C" {
    fn ksj_start() -> i32;
    fn ksj_show_key() -> bool;
    #[cfg(not(feature = "multicell"))]
    fn ksj_reserve_auto_restart() -> bool;
}

pub fn start() {
    // SAFETY: called once after the default NVS partition and event loop are ready.
    let err = unsafe { ksj_start() };
    if err != 0 {
        println!("KSJ state=unavailable error={err}");
    }
    crate::platform::log_heap("after_ksj");
}

pub fn key() {
    // SAFETY: C only reads the immutable key after BLE sync, guarded by an atomic.
    if !unsafe { ksj_show_key() } {
        println!("KSJ state=unavailable hint=\"Wait for KSJ state=ready in node mode\"");
    }
}

#[cfg(not(feature = "multicell"))]
pub fn reserve_auto_restart() -> bool {
    // SAFETY: this atomically excludes an active or concurrent timer start.
    // Call only on the path that will reboot immediately upon success.
    unsafe { ksj_reserve_auto_restart() }
}
