#![allow(unsafe_code)]

//! Denetimli macOS Uyku / Uyanma (`IOKit`) ve Birincil Ağ Değişimi (`SCDynamicStore`) izleyicisi.
//!
//! Tamamen olay güdümlü (`CFRunLoop`) tek bir arka plan iş parçacığında çalışır; boşta
//! %0 CPU tüketir. `kIOMessageCanSystemSleep` ve `kIOMessageSystemWillSleep` bildirimlerini
//! anında `IOAllowPowerChange` ile onayladığı için Mac'in uykuya geçmesini asla geciktirmez.

use crate::darwin_scstore::{
    SCDynamicStoreContext, SCDynamicStoreCreate, SCDynamicStoreCreateRunLoopSource,
    SCDynamicStoreRef, SCDynamicStoreSetNotificationKeys,
};
use core_foundation::array::CFArray;
use core_foundation::base::TCFType;
use core_foundation::runloop::{CFRunLoop, CFRunLoopSource, kCFRunLoopCommonModes};
use core_foundation::string::CFString;
use core_foundation_sys::array::CFArrayRef;
use core_foundation_sys::base::{CFRelease, kCFAllocatorDefault};
use core_foundation_sys::runloop::CFRunLoopSourceRef;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use tokio::sync::mpsc;

type IoConnectT = u32;
type IoObjectT = u32;
type IoReturn = i32;
type IoNotificationPortRef = *mut c_void;
type IoServiceInterestCallback = unsafe extern "C" fn(
    refcon: *mut c_void,
    service: IoObjectT,
    message_type: u32,
    message_argument: *mut c_void,
);

/// `IOKit/IOMessage.h` doğrulamalı güç olayı sabitleri (`sys_iokit = 0xE000_0000`).
const K_IO_MESSAGE_CAN_SYSTEM_SLEEP: u32 = 0xE000_0270;
const K_IO_MESSAGE_SYSTEM_WILL_SLEEP: u32 = 0xE000_0280;
const K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON: u32 = 0xE000_0300;

// SAFETY: Apple macOS IOKit framework (`IOPMLib.h`) stable C-ABI declarations.
#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IORegisterForSystemPower(
        refcon: *mut c_void,
        the_port_ref: *mut IoNotificationPortRef,
        callback: IoServiceInterestCallback,
        notifier: *mut IoObjectT,
    ) -> IoConnectT;

    fn IOAllowPowerChange(kernel_port: IoConnectT, notification_id: isize) -> IoReturn;
    fn IODeregisterForSystemPower(notifier: *mut IoObjectT) -> IoReturn;
    fn IOServiceClose(connect: IoConnectT) -> IoReturn;
    fn IONotificationPortGetRunLoopSource(notify: IoNotificationPortRef) -> CFRunLoopSourceRef;
    fn IONotificationPortDestroy(notify: IoNotificationPortRef);
}

/// Uyku/uyanma veya fiziksel ağ değişimi olayları.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PowerNetworkEvent {
    SystemWillSleep,
    SystemDidWake,
    PrimaryNetworkChanged { changed_keys: Vec<String> },
}

const POWER_EVENT_CHANNEL_CAPACITY: usize = 64;

struct CallbackContext {
    root_port: IoConnectT,
    tx: mpsc::Sender<PowerNetworkEvent>,
}

/// Olay güdümlü macOS uyku/uyanma ve ağ izleyici tutamacı.
#[derive(Debug)]
pub struct PowerNetworkWatcher {
    run_loop: Arc<Mutex<Option<CFRunLoop>>>,
    stop_requested: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PowerNetworkWatcher {
    /// Arka plan `CFRunLoop` izleyicisini başlatır ve sınırlı olay alıcısını döndürür.
    pub fn start() -> (Self, mpsc::Receiver<PowerNetworkEvent>) {
        let (tx, rx) = mpsc::channel(POWER_EVENT_CHANNEL_CAPACITY);
        let run_loop_slot: Arc<Mutex<Option<CFRunLoop>>> = Arc::new(Mutex::new(None));
        let stop_requested = Arc::new(AtomicBool::new(false));
        let slot_clone = Arc::clone(&run_loop_slot);
        let stop_clone = Arc::clone(&stop_requested);

        let handle = thread::Builder::new()
            .name("gs-power-net-watch".to_string())
            .spawn(move || {
                run_watcher_loop(tx, slot_clone, stop_clone);
            })
            .ok();

        (
            Self {
                run_loop: run_loop_slot,
                stop_requested,
                thread: handle,
            },
            rx,
        )
    }

    pub fn stop(&mut self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.run_loop.lock()
            && let Some(rl) = guard.take()
        {
            rl.stop();
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PowerNetworkWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_watcher_loop(
    tx: mpsc::Sender<PowerNetworkEvent>,
    run_loop_slot: Arc<Mutex<Option<CFRunLoop>>>,
    stop_requested: Arc<AtomicBool>,
) {
    let current_rl = CFRunLoop::get_current();
    if let Ok(mut guard) = run_loop_slot.lock() {
        *guard = Some(current_rl.clone());
    }
    // Yarış koruması: `start()` hemen ardından `stop()` çağrıldıysa `run_current()`'a hiç girme.
    if stop_requested.load(Ordering::SeqCst) {
        if let Ok(mut guard) = run_loop_slot.lock() {
            let _ = guard.take();
        }
        return;
    }

    let ctx = Box::new(CallbackContext { root_port: 0, tx });
    let ctx_ptr = Box::into_raw(ctx);

    let mut notify_port: IoNotificationPortRef = ptr::null_mut();
    let mut notifier: IoObjectT = 0;

    // SAFETY: `ctx_ptr`, `notify_port` ve `notifier` bu döngü boyunca geçerlidir;
    // döngü bitiminde Apple'ın belgelediği sırayla deregister + close + destroy yapılır.
    let root_port = unsafe {
        IORegisterForSystemPower(
            ctx_ptr.cast::<c_void>(),
            &mut notify_port,
            power_callback,
            &mut notifier,
        )
    };

    if root_port != 0 {
        // SAFETY: `ctx_ptr` henüz başka iş parçacığına verilmedi; `root_port` callback için yazılır.
        unsafe {
            (*ctx_ptr).root_port = root_port;
            let power_src_ref = IONotificationPortGetRunLoopSource(notify_port);
            if !power_src_ref.is_null() {
                let power_src = CFRunLoopSource::wrap_under_get_rule(power_src_ref);
                current_rl.add_source(&power_src, kCFRunLoopCommonModes);
            }
        }
    }

    // `SCDynamicStore` birincil ağ değişikliği izleyicisi (Wi-Fi/Ethernet değişimi)
    let mut sc_ctx = SCDynamicStoreContext {
        version: 0,
        info: ctx_ptr.cast::<c_void>(),
        retain: None,
        release: None,
        copy_description: None,
    };
    let name = CFString::new("com.greenswitch.netwatch");
    // SAFETY: Geçerli `sc_ctx` ve `name` ile bildirim oturumu oluşturulur.
    let sc_store: SCDynamicStoreRef = unsafe {
        SCDynamicStoreCreate(
            kCFAllocatorDefault,
            name.as_concrete_TypeRef(),
            Some(sc_network_callback),
            &mut sc_ctx,
        )
    };

    if !sc_store.is_null() {
        let watched_keys = CFArray::from_CFTypes(&[
            CFString::new("State:/Network/Global/IPv4"),
            CFString::new("State:/Network/Global/DNS"),
        ]);
        // SAFETY: `sc_store` non-null; `SCDynamicStoreCreateRunLoopSource` +1 sahiplikle döner.
        unsafe {
            let _ = SCDynamicStoreSetNotificationKeys(
                sc_store,
                watched_keys.as_concrete_TypeRef(),
                ptr::null(),
            );
            let sc_src_ref = SCDynamicStoreCreateRunLoopSource(kCFAllocatorDefault, sc_store, 0);
            if !sc_src_ref.is_null() {
                let sc_src = CFRunLoopSource::wrap_under_create_rule(sc_src_ref);
                current_rl.add_source(&sc_src, kCFRunLoopCommonModes);
            }
        }
    }

    // `CFRunLoop::run_current` durdurulana (`rl.stop()`) kadar %0 CPU ile olay bekler.
    if !stop_requested.load(Ordering::SeqCst) {
        CFRunLoop::run_current();
    }

    // Temiz kapanış sırası (Apple `IOPMLib.h` zorunlu sırası):
    // SAFETY: Tüm kaynaklar yukarıda bu iş parçacığında oluşturuldu; CFRunLoop durduktan sonra
    // artık hiçbir callback tetiklenemez.
    unsafe {
        if root_port != 0 {
            let _ = IODeregisterForSystemPower(&mut notifier);
            let _ = IOServiceClose(root_port);
        }
        if !notify_port.is_null() {
            IONotificationPortDestroy(notify_port);
        }
        if !sc_store.is_null() {
            CFRelease(sc_store);
        }
        drop(Box::from_raw(ctx_ptr));
    }
}

unsafe extern "C" fn power_callback(
    refcon: *mut c_void,
    _service: IoObjectT,
    message_type: u32,
    message_argument: *mut c_void,
) {
    if refcon.is_null() {
        return;
    }
    // SAFETY: `refcon`, `run_watcher_loop` içinde yaşayan `CallbackContext`'i gösterir.
    let ctx = unsafe { &*refcon.cast::<CallbackContext>() };
    match message_type {
        K_IO_MESSAGE_CAN_SYSTEM_SLEEP => {
            // SAFETY: Apple belgesine göre `CanSystemSleep` mutlaka onaylanmalıdır.
            unsafe {
                let _ = IOAllowPowerChange(ctx.root_port, message_argument as isize);
            }
        }
        K_IO_MESSAGE_SYSTEM_WILL_SLEEP => {
            let _ = ctx.tx.try_send(PowerNetworkEvent::SystemWillSleep);
            // SAFETY: Uykuyu geciktirmemek için anında `IOAllowPowerChange` çağrılır.
            unsafe {
                let _ = IOAllowPowerChange(ctx.root_port, message_argument as isize);
            }
        }
        K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON => {
            let _ = ctx.tx.try_send(PowerNetworkEvent::SystemDidWake);
        }
        _ => {}
    }
}

unsafe extern "C" fn sc_network_callback(
    _store: SCDynamicStoreRef,
    changed_keys: CFArrayRef,
    info: *mut c_void,
) {
    if info.is_null() {
        return;
    }
    // SAFETY: `info`, `run_watcher_loop` içinde yaşayan `CallbackContext`'i gösterir.
    let ctx = unsafe { &*info.cast::<CallbackContext>() };
    let mut keys = Vec::new();
    if !changed_keys.is_null() {
        // SAFETY: `changed_keys`, `SCDynamicStore` callback'ine geçilen geçici `CFArray[CFString]`'tir.
        let arr = unsafe { CFArray::<CFString>::wrap_under_get_rule(changed_keys) };
        for k in arr.iter() {
            keys.push(k.to_string());
        }
    }
    let _ = ctx
        .tx
        .try_send(PowerNetworkEvent::PrimaryNetworkChanged { changed_keys: keys });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn power_and_network_watcher_starts_and_stops_cleanly() {
        let (mut watcher, _rx) = PowerNetworkWatcher::start();
        std::thread::sleep(Duration::from_millis(120));
        watcher.stop();
        // İkinci kez stop çağırmak idempotent ve güvenli olmalı
        watcher.stop();
    }

    #[test]
    fn immediate_stop_after_start_never_deadlocks() {
        for _ in 0..5 {
            let (mut watcher, _rx) = PowerNetworkWatcher::start();
            // Arka plan thread'i CFRunLoop'u kaydetmeden hemen stop() çağrısı yarışı
            watcher.stop();
        }
    }
}
