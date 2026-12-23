use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Instant;

/// Teşhis olayının ait olduğu katman.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticLayer {
    Baseline,
    Dns,
    TcpTls,
    UdpVoice,
    Summary,
}

/// Olay önem düzeyi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

/// Bellek içinde tutulan tekil teşhis olayı.
///
/// Kişisel veri veya disk zaman damgası biriktirmemek için yalnızca test başlangıcından
/// itibaren geçen göreli süreyi (`elapsed_ms`) saklar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub elapsed_ms: u64,
    pub layer: DiagnosticLayer,
    pub level: LogLevel,
    pub message: String,
}

/// Sabit kapasiteli, yalnızca bellek içi (in-memory) halka tampon.
///
/// Bu yapı hiçbir dosya G/Ç işlemi içermez; süreç kapandığında tüm kayıtlar bellekten düşer.
#[derive(Debug)]
pub struct InMemoryRingLog {
    capacity: usize,
    started_at: Instant,
    entries: Mutex<VecDeque<LogEntry>>,
}

impl InMemoryRingLog {
    /// Varsayılan halka tampon kapasitesi (en fazla 256 olay).
    pub const DEFAULT_CAPACITY: usize = 256;

    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            started_at: Instant::now(),
            entries: Mutex::new(VecDeque::with_capacity(cap)),
        }
    }

    pub fn record(&self, layer: DiagnosticLayer, level: LogLevel, message: impl Into<String>) {
        let elapsed_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let entry = LogEntry {
            elapsed_ms,
            layer,
            level,
            message: message.into(),
        };

        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(entry);
        }
    }

    pub fn info(&self, layer: DiagnosticLayer, message: impl Into<String>) {
        self.record(layer, LogLevel::Info, message);
    }

    pub fn warn(&self, layer: DiagnosticLayer, message: impl Into<String>) {
        self.record(layer, LogLevel::Warn, message);
    }

    pub fn error(&self, layer: DiagnosticLayer, message: impl Into<String>) {
        self.record(layer, LogLevel::Error, message);
    }

    /// Mevcut olayların anlık kopyasını döndürür.
    pub fn snapshot(&self) -> Vec<LogEntry> {
        self.entries
            .lock()
            .map(|guard| guard.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Bellek içi tüm olayları temizler.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
        }
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for InMemoryRingLog {
    fn default() -> Self {
        Self::new(Self::DEFAULT_CAPACITY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_log_bounds_capacity_and_evicts_oldest() {
        let log = InMemoryRingLog::new(3);
        log.info(DiagnosticLayer::Dns, "bir");
        log.info(DiagnosticLayer::Dns, "iki");
        log.warn(DiagnosticLayer::TcpTls, "uc");
        log.error(DiagnosticLayer::UdpVoice, "dort");

        let items = log.snapshot();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].message, "iki");
        assert_eq!(items[1].message, "uc");
        assert_eq!(items[2].message, "dort");
        assert_eq!(items[2].level, LogLevel::Error);
    }

    #[test]
    fn ring_log_clear_empties_buffer() {
        let log = InMemoryRingLog::default();
        log.info(DiagnosticLayer::Baseline, "test");
        assert!(!log.is_empty());
        log.clear();
        assert!(log.is_empty());
    }
}
