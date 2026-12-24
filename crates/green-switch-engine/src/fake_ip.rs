use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::RwLock;
use std::time::{Duration, Instant};

/// RFC 2544 (198.18.0.0/15) Fake-IP havuz aralığı.
/// `198.18.0.1` yerel `utun` DNS adresi için ayrılmıştır; istemci eşlemeleri `.16`'dan başlar.
const POOL_START: u32 = u32::from_be_bytes([198, 18, 0, 16]);
const POOL_END: u32 = u32::from_be_bytes([198, 19, 255, 250]);

/// Önbellek durumu (B4 stale-while-revalidate).
#[derive(Debug, Clone)]
pub enum FakeIpLookup {
    /// Kayıt TTL içinde taze; doğrudan kullanılabilir.
    Fresh(FakeIpEntry),
    /// Kayıt TTL'yi geçti ama `ttl + max_stale` içinde; anında sunulup arka planda yenilenebilir.
    Stale(FakeIpEntry),
    /// Kayıt yok veya `max_stale` sınırını aştı; senkron DoH zorunlu.
    ExpiredOrMissing,
}

/// Tek bir Fake-IP <-> (Alan Adı, Gerçek IP'ler) bellek içi eşlemesi.
#[derive(Debug, Clone)]
pub struct FakeIpEntry {
    pub fake_ip: Ipv4Addr,
    pub domain: String,
    pub real_ips: Vec<Ipv4Addr>,
    pub updated_at: Instant,
    pub ttl: Duration,
    pub max_stale: Duration,
}

impl FakeIpEntry {
    pub fn is_fresh(&self) -> bool {
        self.updated_at.elapsed() < self.ttl
    }

    pub fn is_within_max_stale(&self) -> bool {
        self.updated_at.elapsed() < self.ttl.saturating_add(self.max_stale)
    }
}

#[derive(Debug)]
struct InnerTable {
    next_cursor: u32,
    by_fake_ip: HashMap<Ipv4Addr, FakeIpEntry>,
    by_domain: HashMap<String, Ipv4Addr>,
}

/// Çift yönlü, yalnızca bellek içi (diske yazmayan) RFC 2544 Fake-IP eşleme tablosu.
#[derive(Debug)]
pub struct FakeIpTable {
    inner: RwLock<InnerTable>,
    cache_ttl: Duration,
    max_stale: Duration,
}

impl FakeIpTable {
    /// Varsayılan bellek içi DoH önbellek süresi (2 dakika; istemciye dönen DNS TTL'i 5 sn tutulur).
    pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(120);
    /// Varsayılan azami bayat (stale-while-revalidate) penceresi (5 dakika — sınırlı süre).
    pub const DEFAULT_MAX_STALE: Duration = Duration::from_secs(300);

    pub fn new(cache_ttl: Duration) -> Self {
        Self::new_with_stale(cache_ttl, Self::DEFAULT_MAX_STALE)
    }

    pub fn new_with_stale(cache_ttl: Duration, max_stale: Duration) -> Self {
        Self {
            inner: RwLock::new(InnerTable {
                next_cursor: POOL_START,
                by_fake_ip: HashMap::new(),
                by_domain: HashMap::new(),
            }),
            cache_ttl,
            max_stale,
        }
    }

    /// Alan adı için taze / bayat (max-stale içinde) / süresi dolmuş durumunu döndürür (B4).
    pub fn lookup_cache_state_by_domain(&self, domain: &str) -> FakeIpLookup {
        let key = normalize_domain(domain);
        let Ok(guard) = self.inner.read() else {
            return FakeIpLookup::ExpiredOrMissing;
        };
        let Some(fake_ip) = guard.by_domain.get(&key) else {
            return FakeIpLookup::ExpiredOrMissing;
        };
        let Some(entry) = guard.by_fake_ip.get(fake_ip) else {
            return FakeIpLookup::ExpiredOrMissing;
        };
        if entry.is_fresh() {
            FakeIpLookup::Fresh(entry.clone())
        } else if entry.is_within_max_stale() {
            FakeIpLookup::Stale(entry.clone())
        } else {
            FakeIpLookup::ExpiredOrMissing
        }
    }

    /// Alan adı için taze bir kayıt varsa Fake-IP'sini döndürür (DoH çağrısını atlar).
    pub fn lookup_fresh_by_domain(&self, domain: &str) -> Option<FakeIpEntry> {
        match self.lookup_cache_state_by_domain(domain) {
            FakeIpLookup::Fresh(entry) => Some(entry),
            FakeIpLookup::Stale(_) | FakeIpLookup::ExpiredOrMissing => None,
        }
    }

    /// Bir alan adı için gerçek (yalnızca kamusal) IP listesini kaydeder ve kararlı bir `198.18.x.y` Fake-IP atar.
    ///
    /// Güvenlik kuralı: Loopback (`127.0.0.0/8`), LAN (`10/8`, `172.16/12`, `192.168/16`),
    /// link-local (`169.254/16`) ve Fake-IP (`198.18.0.0/15` — kendi kendine yönlendirme döngüsü)
    /// adresleri kesinlikle elenir; geriye kamusal IP kalmazsa `None` döner.
    pub fn assign_or_update(&self, domain: &str, real_ips: Vec<Ipv4Addr>) -> Option<FakeIpEntry> {
        let public_ips = green_switch_core::diagnostics::dns::filter_public_ipv4(real_ips);
        self.assign_or_update_inner(domain, public_ips)
    }

    #[cfg(test)]
    pub(crate) fn assign_test_unfiltered(
        &self,
        domain: &str,
        real_ips: Vec<Ipv4Addr>,
    ) -> Option<FakeIpEntry> {
        self.assign_or_update_inner(domain, real_ips)
    }

    fn assign_or_update_inner(&self, domain: &str, real_ips: Vec<Ipv4Addr>) -> Option<FakeIpEntry> {
        if real_ips.is_empty() {
            return None;
        }
        let key = normalize_domain(domain);
        let mut guard = self.inner.write().ok()?;

        if let Some(&existing_ip) = guard.by_domain.get(&key) {
            let entry = FakeIpEntry {
                fake_ip: existing_ip,
                domain: key,
                real_ips,
                updated_at: Instant::now(),
                ttl: self.cache_ttl,
                max_stale: self.max_stale,
            };
            guard.by_fake_ip.insert(existing_ip, entry.clone());
            return Some(entry);
        }

        let allocated_ip = Ipv4Addr::from(guard.next_cursor);
        guard.next_cursor = if guard.next_cursor >= POOL_END {
            POOL_START
        } else {
            guard.next_cursor + 1
        };

        // Havuz tamamen dolup başa sardıysa eski alan adı eşlemesini temizle
        if let Some(old) = guard.by_fake_ip.remove(&allocated_ip) {
            guard.by_domain.remove(&old.domain);
        }

        let entry = FakeIpEntry {
            fake_ip: allocated_ip,
            domain: key.clone(),
            real_ips,
            updated_at: Instant::now(),
            ttl: self.cache_ttl,
            max_stale: self.max_stale,
        };
        guard.by_domain.insert(key, allocated_ip);
        guard.by_fake_ip.insert(allocated_ip, entry.clone());
        Some(entry)
    }

    /// `utun` üzerinden gelen bir `198.18.x.y` hedef IP'sinin gerçek alan adı ve IP listesini bulur.
    pub fn lookup_by_fake_ip(&self, fake_ip: Ipv4Addr) -> Option<FakeIpEntry> {
        let guard = self.inner.read().ok()?;
        guard.by_fake_ip.get(&fake_ip).cloned()
    }

    /// İzin verilen kapı alan adı listesinde eşleşme olup olmadığını kesin sınırlarla kontrol eder.
    ///
    /// Örneğin `allowed = ["discord.com"]` için:
    /// - `discord.com` -> `true`
    /// - `cdn.discord.com` -> `true`
    /// - `notdiscord.com` -> `false` (sonek sızıntısı önlenir!)
    pub fn is_domain_allowed(query_domain: &str, allowed_domains: &[String]) -> bool {
        let q = normalize_domain(query_domain);
        if q.is_empty() {
            return false;
        }
        allowed_domains.iter().any(|allowed| {
            let a = normalize_domain(allowed);
            if q == a {
                return true;
            }
            if q.len() > a.len() && q.ends_with(&a) {
                let boundary = q.len() - a.len() - 1;
                return q.as_bytes().get(boundary) == Some(&b'.');
            }
            false
        })
    }

    pub fn len(&self) -> usize {
        self.inner.read().map(|g| g.by_fake_ip.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for FakeIpTable {
    fn default() -> Self {
        Self::new(Self::DEFAULT_CACHE_TTL)
    }
}

pub fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_allowlist_matches_exact_and_subdomains_only() {
        let allowed = vec!["discord.com".to_string(), "discord.media".to_string()];

        assert!(FakeIpTable::is_domain_allowed("discord.com", &allowed));
        assert!(FakeIpTable::is_domain_allowed("DISCORD.COM.", &allowed));
        assert!(FakeIpTable::is_domain_allowed(
            "status.discord.com",
            &allowed
        ));
        assert!(FakeIpTable::is_domain_allowed(
            "rotterdam10542.discord.media",
            &allowed
        ));

        // Banka, günlük site ve benzer sonek saldırıları kesinlikle reddedilmeli
        assert!(!FakeIpTable::is_domain_allowed("notdiscord.com", &allowed));
        assert!(!FakeIpTable::is_domain_allowed("garanti.com.tr", &allowed));
        assert!(!FakeIpTable::is_domain_allowed("turkiye.gov.tr", &allowed));
        assert!(!FakeIpTable::is_domain_allowed("", &allowed));
    }

    #[test]
    fn fake_ip_assignment_is_stable_and_bidirectional() {
        let table = FakeIpTable::default();
        let ip1 = Ipv4Addr::new(162, 159, 138, 232);
        let ip2 = Ipv4Addr::new(162, 159, 133, 234);

        let e1 = table.assign_or_update("Discord.com.", vec![ip1]);
        assert!(e1.is_some());
        let Some(e1) = e1 else { return };
        assert_eq!(e1.fake_ip, Ipv4Addr::new(198, 18, 0, 16));

        // Aynı alan adı tekrar güncellenirse aynı Fake-IP korunur
        let e1_again = table.assign_or_update("discord.com", vec![ip1, ip2]);
        assert_eq!(e1_again.as_ref().map(|e| e.fake_ip), Some(e1.fake_ip));

        // Farklı alan adı sonraki Fake-IP'yi alır
        let e2 = table.assign_or_update("gateway.discord.gg", vec![ip2]);
        assert_eq!(
            e2.as_ref().map(|e| e.fake_ip),
            Some(Ipv4Addr::new(198, 18, 0, 17))
        );

        let reverse = table.lookup_by_fake_ip(e1.fake_ip);
        assert_eq!(
            reverse.as_ref().map(|e| e.domain.as_str()),
            Some("discord.com")
        );
        assert_eq!(reverse.map(|e| e.real_ips), Some(vec![ip1, ip2]));
    }

    #[test]
    fn rejects_non_public_lan_loopback_and_self_loop_fake_ips() {
        let table = FakeIpTable::default();

        // Loopback, LAN, cloud metadata (169.254.169.254) ve RFC 2544 kendi kendine döngü IP'leri reddedilmeli
        for bad in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(198, 18, 0, 16),
            Ipv4Addr::new(198, 19, 1, 1),
        ] {
            assert!(
                table
                    .assign_or_update("evil.discord.media", vec![bad])
                    .is_none(),
                "non-public IP {bad} must NEVER be accepted into FakeIpTable"
            );
        }
        assert!(table.is_empty());

        // Karışık listede yalnızca kamusal IP korunmalı
        let mixed = table.assign_or_update(
            "discord.com",
            vec![
                Ipv4Addr::new(127, 0, 0, 1),
                Ipv4Addr::new(198, 18, 0, 16),
                Ipv4Addr::new(162, 159, 138, 232),
            ],
        );
        assert_eq!(
            mixed.map(|e| e.real_ips),
            Some(vec![Ipv4Addr::new(162, 159, 138, 232)])
        );
    }
}
