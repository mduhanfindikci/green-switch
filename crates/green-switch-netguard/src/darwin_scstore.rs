#![allow(unsafe_code)]

//! Denetimli macOS `SystemConfiguration.framework` (`SCDynamicStore`) FFI sarmalayıcısı.
//!
//! `SCDynamicStoreAddTemporaryValue` ile eklenen Split-DNS anahtarları **yalnızca `configd`
//! belleğinde (RAM)** yaşar ve bu oturumun yaşam döngüsüne bağlıdır. Süreç normal kapandığında,
//! `panic` ettiğinde, `SIGKILL` (`kill -9`) aldığında veya Mac yeniden başlatıldığında
//! `configd` bu anahtarları **otomatik olarak siler**.

use crate::error::NetGuardError;
use crate::{APP_IDENTIFIER, LEGACY_SC_SERVICE_ID, SC_SERVICE_ID};
use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::{CFDictionary, CFMutableDictionary};
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::array::CFArrayRef;
use core_foundation_sys::base::{
    Boolean, CFAllocatorRef, CFIndex, CFRelease, CFTypeRef, kCFAllocatorDefault,
};
use core_foundation_sys::runloop::CFRunLoopSourceRef;
use core_foundation_sys::string::CFStringRef;
use std::ffi::c_void;
use std::ptr;

pub type SCDynamicStoreRef = *const c_void;
pub type SCDynamicStoreCallBack = Option<
    unsafe extern "C" fn(store: SCDynamicStoreRef, changed_keys: CFArrayRef, info: *mut c_void),
>;

#[derive(Debug)]
#[repr(C)]
pub struct SCDynamicStoreContext {
    pub version: CFIndex,
    pub info: *mut c_void,
    pub retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    pub release: Option<unsafe extern "C" fn(*const c_void)>,
    pub copy_description: Option<unsafe extern "C" fn(*const c_void) -> CFStringRef>,
}

// SAFETY: Apple macOS SystemConfiguration.framework (`SCDynamicStore.h`) stable C-ABI declarations.
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    pub fn SCDynamicStoreCreate(
        allocator: CFAllocatorRef,
        name: CFStringRef,
        callout: SCDynamicStoreCallBack,
        context: *mut SCDynamicStoreContext,
    ) -> SCDynamicStoreRef;

    pub fn SCDynamicStoreCopyValue(store: SCDynamicStoreRef, key: CFStringRef) -> CFTypeRef;

    pub fn SCDynamicStoreAddTemporaryValue(
        store: SCDynamicStoreRef,
        key: CFStringRef,
        value: CFTypeRef,
    ) -> Boolean;

    pub fn SCDynamicStoreRemoveValue(store: SCDynamicStoreRef, key: CFStringRef) -> Boolean;

    pub fn SCDynamicStoreSetNotificationKeys(
        store: SCDynamicStoreRef,
        keys: CFArrayRef,
        patterns: CFArrayRef,
    ) -> Boolean;

    pub fn SCDynamicStoreCreateRunLoopSource(
        allocator: CFAllocatorRef,
        store: SCDynamicStoreRef,
        order: CFIndex,
    ) -> CFRunLoopSourceRef;
}

/// Sistem birincil IPv4 durumu (`State:/Network/Global/IPv4`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalIpv4State {
    pub primary_interface: Option<String>,
    pub primary_service_id: Option<String>,
    pub router: Option<String>,
}

pub fn sc_dns_key() -> String {
    format!("State:/Network/Service/{SC_SERVICE_ID}/DNS")
}

pub fn sc_ipv4_key() -> String {
    format!("State:/Network/Service/{SC_SERVICE_ID}/IPv4")
}

/// Bellek içi (RAM-only) geçici Split-DNS oturumu.
///
/// Bu nesne canlı tutulduğu sürece yalnızca belirtilen kapı alan adları `server_ipv4`
/// adresine yönlendirilir. Nesne bırakıldığında veya süreç `SIGKILL` ile sonlandırıldığında
/// `configd` tüm kayıtları otomatik olarak temizler.
#[derive(Debug)]
pub struct EphemeralSplitDnsSession {
    store: SCDynamicStoreRef,
    dns_key: String,
    ipv4_key: String,
    domains: Vec<String>,
    server_ipv4: String,
    utun_interface: String,
}

// SAFETY: `SCDynamicStoreRef` CoreFoundation tarafından thread-safe olarak tanımlanır
// ve bu yapı yalnızca tekil sahiplikle `&mut`/drop veya okuma üzerinden kullanılır.
unsafe impl Send for EphemeralSplitDnsSession {}

impl EphemeralSplitDnsSession {
    /// Geçici bellek içi Split-DNS kaydını (`SCDynamicStoreAddTemporaryValue`) oluşturur.
    pub fn register(
        utun_interface: &str,
        server_ipv4: &str,
        domains: &[String],
    ) -> Result<Self, NetGuardError> {
        if domains.is_empty() {
            return Err(NetGuardError::DynamicStoreError(
                "Split-DNS için en az bir alan adı gerekir".to_string(),
            ));
        }

        let session_name = CFString::new(APP_IDENTIFIER);
        // SAFETY: `kCFAllocatorDefault` ve geçerli `CFStringRef`; NULL callback/context salt yazma oturumu için geçerlidir.
        let store = unsafe {
            SCDynamicStoreCreate(
                kCFAllocatorDefault,
                session_name.as_concrete_TypeRef(),
                None,
                ptr::null_mut(),
            )
        };
        if store.is_null() {
            return Err(NetGuardError::DynamicStoreError(
                "SCDynamicStore oturumu açılamadı".to_string(),
            ));
        }

        let session = Self {
            store,
            dns_key: sc_dns_key(),
            ipv4_key: sc_ipv4_key(),
            domains: domains.to_vec(),
            server_ipv4: server_ipv4.to_string(),
            utun_interface: utun_interface.to_string(),
        };

        session.apply_temporary_keys()?;
        Ok(session)
    }

    pub fn domains(&self) -> &[String] {
        &self.domains
    }

    pub fn dns_key(&self) -> &str {
        &self.dns_key
    }

    /// Geçici DNS ve yardımcı IPv4 arayüz meta anahtarlarını `configd` belleğine yazar.
    pub fn apply_temporary_keys(&self) -> Result<(), NetGuardError> {
        // Önce aynı anahtardan kalmış bir kayıt varsa temizle (SCDynamicStoreAddTemporaryValue yalnızca yoksa ekler)
        self.remove_keys_best_effort();

        // 1. Yardımcı IPv4 arayüz meta kaydı (mDNSResponder'ın utun arayüzüne temiz bağlaması için)
        let mut ipv4_dict = CFMutableDictionary::<CFString, CFType>::new();
        ipv4_dict.set(
            CFString::new("InterfaceName"),
            CFString::new(&self.utun_interface).as_CFType(),
        );
        let addrs_arr = CFArray::from_CFTypes(&[CFString::new(crate::UTUN_LOCAL_IPV4)]);
        ipv4_dict.set(CFString::new("Addresses"), addrs_arr.as_CFType());

        let cf_ipv4_key = CFString::new(&self.ipv4_key);
        // SAFETY: Geçerli `store`, `CFStringRef` ve `CFDictionaryRef` ile geçici değer ekleme.
        let ok_ipv4 = unsafe {
            SCDynamicStoreAddTemporaryValue(
                self.store,
                cf_ipv4_key.as_concrete_TypeRef(),
                ipv4_dict.as_CFTypeRef(),
            )
        };
        if ok_ipv4 == 0 {
            return Err(NetGuardError::PrivilegeRequired(format!(
                "SCDynamicStoreAddTemporaryValue({}) reddedildi (root yetkisi gerekir)",
                self.ipv4_key
            )));
        }

        // 2. Katı Split-DNS kaydı — YALNIZCA `SupplementalMatchDomains` içindeki alan adları!
        let mut dns_dict = CFMutableDictionary::<CFString, CFType>::new();
        let servers_arr = CFArray::from_CFTypes(&[CFString::new(&self.server_ipv4)]);
        let domains_cf: Vec<CFString> = self.domains.iter().map(|d| CFString::new(d)).collect();
        let domains_arr = CFArray::from_CFTypes(&domains_cf);
        let orders_cf: Vec<CFNumber> = (0..self.domains.len())
            .map(|_| CFNumber::from(50_000_i32))
            .collect();
        let orders_arr = CFArray::from_CFTypes(&orders_cf);

        dns_dict.set(CFString::new("ServerAddresses"), servers_arr.as_CFType());
        dns_dict.set(
            CFString::new("SupplementalMatchDomains"),
            domains_arr.as_CFType(),
        );
        dns_dict.set(
            CFString::new("SupplementalMatchOrders"),
            orders_arr.as_CFType(),
        );
        dns_dict.set(
            CFString::new("SearchOrder"),
            CFNumber::from(50_000_i32).as_CFType(),
        );

        let cf_dns_key = CFString::new(&self.dns_key);
        // SAFETY: Geçerli `store`, `CFStringRef` ve `CFDictionaryRef` ile geçici Split-DNS kaydı.
        let ok_dns = unsafe {
            SCDynamicStoreAddTemporaryValue(
                self.store,
                cf_dns_key.as_concrete_TypeRef(),
                dns_dict.as_CFTypeRef(),
            )
        };
        if ok_dns == 0 {
            self.remove_keys_best_effort();
            return Err(NetGuardError::PrivilegeRequired(format!(
                "SCDynamicStoreAddTemporaryValue({}) reddedildi (root yetkisi gerekir)",
                self.dns_key
            )));
        }

        Ok(())
    }

    /// Uyku/uyanma sonrası anahtarın hâlâ `configd` içinde olduğunu doğrular; silinmişse yeniler.
    pub fn verify_or_reassert(&self) -> Result<bool, NetGuardError> {
        if is_green_switch_sc_dns_present() {
            return Ok(false);
        }
        self.apply_temporary_keys()?;
        Ok(true)
    }

    fn remove_keys_best_effort(&self) {
        let cf_dns_key = CFString::new(&self.dns_key);
        let cf_ipv4_key = CFString::new(&self.ipv4_key);
        // SAFETY: `self.store` bu nesne canlı olduğu sürece geçerlidir.
        unsafe {
            let _ = SCDynamicStoreRemoveValue(self.store, cf_dns_key.as_concrete_TypeRef());
            let _ = SCDynamicStoreRemoveValue(self.store, cf_ipv4_key.as_concrete_TypeRef());
        }
    }
}

impl Drop for EphemeralSplitDnsSession {
    fn drop(&mut self) {
        self.remove_keys_best_effort();
        if !self.store.is_null() {
            // SAFETY: `SCDynamicStoreCreate` +1 sahiplikle oluşturuldu; burada tek kez serbest bırakılır.
            unsafe {
                CFRelease(self.store);
            }
            self.store = ptr::null();
        }
    }
}

/// Salt okunur: `State:/Network/Global/IPv4` üzerinden birincil arayüz, servis ve ağ geçidini okur.
pub fn read_global_ipv4_state() -> GlobalIpv4State {
    let Some(dict) = copy_sc_dictionary("State:/Network/Global/IPv4") else {
        return GlobalIpv4State::default();
    };
    GlobalIpv4State {
        primary_interface: get_dict_string(&dict, "PrimaryInterface"),
        primary_service_id: get_dict_string(&dict, "PrimaryService"),
        router: get_dict_string(&dict, "Router"),
    }
}

/// Salt okunur: `State:/Network/Global/DNS` üzerindeki genel DNS sunucularını okur.
pub fn read_global_dns_servers() -> Vec<String> {
    let Some(dict) = copy_sc_dictionary("State:/Network/Global/DNS") else {
        return Vec::new();
    };
    get_dict_string_array(&dict, "ServerAddresses")
}

/// Salt okunur: Green Switch'e ait geçici Split-DNS kaydının şu an `configd`'de olup olmadığını kontrol eder.
pub fn is_green_switch_sc_dns_present() -> bool {
    let legacy_dns_key = format!("State:/Network/Service/{LEGACY_SC_SERVICE_ID}/DNS");
    copy_sc_dictionary(&sc_dns_key()).is_some() || copy_sc_dictionary(&legacy_dns_key).is_some()
}

/// Kurtarma/kaldırma: Green Switch'in `SCDynamicStore` anahtarlarını (varsa eski prototip dahil) açıkça kaldırır.
pub fn force_remove_green_switch_sc_keys() -> Result<bool, NetGuardError> {
    let session_name = CFString::new(APP_IDENTIFIER);
    // SAFETY: Geçerli allocator ve session adı ile salt yönetim oturumu açılır.
    let store = unsafe {
        SCDynamicStoreCreate(
            kCFAllocatorDefault,
            session_name.as_concrete_TypeRef(),
            None,
            ptr::null_mut(),
        )
    };
    if store.is_null() {
        return Err(NetGuardError::DynamicStoreError(
            "SCDynamicStore oturumu açılamadı".to_string(),
        ));
    }

    let dns_k = CFString::new(&sc_dns_key());
    let ipv4_k = CFString::new(&sc_ipv4_key());
    let legacy_dns_k = CFString::new(&format!(
        "State:/Network/Service/{LEGACY_SC_SERVICE_ID}/DNS"
    ));
    let legacy_ipv4_k = CFString::new(&format!(
        "State:/Network/Service/{LEGACY_SC_SERVICE_ID}/IPv4"
    ));
    // SAFETY: Geçerli `store` ile yalnızca kendi servis anahtarlarımız silinir ve oturum serbest bırakılır.
    let removed = unsafe {
        let r1 = SCDynamicStoreRemoveValue(store, dns_k.as_concrete_TypeRef()) != 0;
        let r2 = SCDynamicStoreRemoveValue(store, ipv4_k.as_concrete_TypeRef()) != 0;
        let r3 = SCDynamicStoreRemoveValue(store, legacy_dns_k.as_concrete_TypeRef()) != 0;
        let r4 = SCDynamicStoreRemoveValue(store, legacy_ipv4_k.as_concrete_TypeRef()) != 0;
        CFRelease(store);
        r1 || r2 || r3 || r4
    };
    Ok(removed)
}

fn copy_sc_dictionary(key: &str) -> Option<CFDictionary> {
    let name = CFString::new("com.greenswitch.reader");
    // SAFETY: Salt okunur `SCDynamicStoreCreate` oturumu.
    let store = unsafe {
        SCDynamicStoreCreate(
            kCFAllocatorDefault,
            name.as_concrete_TypeRef(),
            None,
            ptr::null_mut(),
        )
    };
    if store.is_null() {
        return None;
    }

    let cf_key = CFString::new(key);
    // SAFETY: `SCDynamicStoreCopyValue` +1 sahiplikle nullable `CFTypeRef` döndürür; `store` hemen bırakılır.
    let raw_val = unsafe {
        let v = SCDynamicStoreCopyValue(store, cf_key.as_concrete_TypeRef());
        CFRelease(store);
        v
    };
    if raw_val.is_null() {
        return None;
    }

    // SAFETY: `raw_val` non-null ve Create/Copy kuralıyla sahipliği bize ait.
    let cf_type = unsafe { CFType::wrap_under_create_rule(raw_val) };
    cf_type.downcast::<CFDictionary>()
}

fn get_dict_string(dict: &CFDictionary, key: &str) -> Option<String> {
    let k = CFString::new(key);
    let raw_ptr = dict.find(k.as_CFTypeRef())?;
    // SAFETY: `dict` canlıdır ve `raw_ptr` sözlük içindeki geçerli bir `CFTypeRef`'e işaret eder (Get kuralı).
    let val = unsafe { CFType::wrap_under_get_rule(*raw_ptr) };
    val.downcast::<CFString>().map(|s| s.to_string())
}

fn get_dict_string_array(dict: &CFDictionary, key: &str) -> Vec<String> {
    let k = CFString::new(key);
    let Some(raw_ptr) = dict.find(k.as_CFTypeRef()) else {
        return Vec::new();
    };
    // SAFETY: `dict` canlıdır ve `raw_ptr` sözlük içindeki geçerli bir `CFTypeRef`'e işaret eder (Get kuralı).
    let val = unsafe { CFType::wrap_under_get_rule(*raw_ptr) };
    let Some(arr) = val.downcast::<CFArray>() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item_ptr in arr.iter() {
        // SAFETY: `arr` canlıdır ve her eleman geçerli bir `CFTypeRef` işaretçisidir (Get kuralı).
        let elem = unsafe { CFType::wrap_under_get_rule(*item_ptr) };
        if let Some(s) = elem.downcast::<CFString>() {
            out.push(s.to_string());
        }
    }
    out
}
