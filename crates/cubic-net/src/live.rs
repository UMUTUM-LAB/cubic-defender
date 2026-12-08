//! Affichage **en direct** d'une capture pktmon.
//!
//! Pendant que pktmon enregistre le fichier, on écoute aussi, en temps réel,
//! le fournisseur ETW de pktmon (Microsoft-Windows-PktMon) : chaque paquet
//! filtré y passe avec son contenu. On en tire un instantané (derniers paquets,
//! débit, analyse partielle) écrit chaque seconde dans un fichier JSON que
//! l'interface relit.

use crate::packets::{describe, Analyzer, Frame, LivePacket};
use serde::Serialize;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Nombre de paquets récents conservés pour l'affichage.
pub const RECENT: usize = 150;

#[derive(Default)]
pub struct LiveState {
    pub analyzer: Analyzer,
    pub recent: VecDeque<LivePacket>,
    pub seq: u64,
    pub start: Option<Instant>,
    /// Octets par seconde (dernières 120 secondes).
    pub rate: VecDeque<u64>,
    last_bytes: u64,
}

impl LiveState {
    pub fn feed(&mut self, linktype: u16, data: &[u8]) {
        let start = *self.start.get_or_insert_with(Instant::now);
        let ms = start.elapsed().as_millis() as u64;
        let before = self.analyzer.packets();
        self.analyzer.feed(&Frame { linktype, ts_us: ms * 1000, data });
        if self.analyzer.packets() == before {
            return; // doublon
        }
        if let Some((src, dst, proto, sport, dport, len, info)) = describe(linktype, data) {
            self.seq += 1;
            self.recent.push_back(LivePacket { seq: self.seq, ms, src, dst, proto, sport, dport, len, info });
            if self.recent.len() > RECENT {
                self.recent.pop_front();
            }
        }
    }

    /// À appeler chaque seconde : mémorise le débit.
    pub fn tick(&mut self) {
        let b = self.analyzer.bytes();
        self.rate.push_back(b - self.last_bytes);
        self.last_bytes = b;
        if self.rate.len() > 120 {
            self.rate.pop_front();
        }
    }
}

#[derive(Serialize)]
pub struct Snapshot<'a> {
    pub elapsed: u64,
    pub duration: u64,
    /// L'écoute en direct fonctionne-t-elle ? (`None` : pas encore de paquet)
    pub live: bool,
    pub packets: u64,
    pub bytes: u64,
    pub rate: &'a VecDeque<u64>,
    pub recent: &'a VecDeque<LivePacket>,
    pub analysis: crate::packets::Analysis,
    pub done: bool,
}

/// Écrit l'instantané de façon atomique (fichier temporaire puis renommage).
pub fn write_snapshot(path: &Path, st: &LiveState, elapsed: u64, duration: u64, live: bool, done: bool) {
    let snap = Snapshot {
        elapsed,
        duration,
        live,
        packets: st.analyzer.packets(),
        bytes: st.analyzer.bytes(),
        rate: &st.rate,
        recent: &st.recent,
        analysis: st.analyzer.snapshot(),
        done,
    };
    if let Ok(json) = serde_json::to_vec(&snap) {
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

#[cfg(windows)]
mod etw {
    use super::*;
    use ferrisetw::parser::Parser;
    use ferrisetw::provider::Provider;
    use ferrisetw::schema_locator::SchemaLocator;
    use ferrisetw::trace::UserTrace;
    use ferrisetw::EventRecord;

    /// Microsoft-Windows-PktMon.
    const PKTMON: &str = "4D4F80D9-C8BD-4D73-BB5B-19C90402C5AC";
    const SESSION: &str = "CubicDefender-PktMonLive";

    pub struct LiveTrace {
        _trace: UserTrace,
    }

    pub fn start(state: Arc<Mutex<LiveState>>) -> Result<LiveTrace, String> {
        let _ = ferrisetw::trace::stop_trace_by_name(SESSION);
        let cb = move |record: &EventRecord, locator: &SchemaLocator| {
            let Ok(schema) = locator.event_schema(record) else { return };
            let parser = Parser::create(record, &schema);
            let Ok(payload) = parser.try_parse::<Vec<u8>>("Payload") else { return };
            if payload.len() < 14 {
                return;
            }
            // PacketType 1 = Ethernet ; d'autres valeurs (Wi-Fi natif...) sont rares sur les cartes.
            let lt = match parser.try_parse::<u16>("PacketType") {
                Ok(1) | Err(_) => 1u16,
                Ok(_) => return,
            };
            state.lock().unwrap().feed(lt, &payload);
        };
        let provider = Provider::by_guid(PKTMON).any(u64::MAX).level(0xff).add_callback(cb).build();
        let trace = UserTrace::new()
            .named(String::from(SESSION))
            .enable(provider)
            .start_and_process()
            .map_err(|e| format!("écoute en direct indisponible : {e:?}"))?;
        Ok(LiveTrace { _trace: trace })
    }

    pub fn stop() {
        let _ = ferrisetw::trace::stop_trace_by_name(SESSION);
    }
}

#[cfg(windows)]
pub use etw::{start, stop, LiveTrace};

#[cfg(not(windows))]
pub struct LiveTrace;

#[cfg(not(windows))]
pub fn start(_state: Arc<Mutex<LiveState>>) -> Result<LiveTrace, String> {
    Err("écoute en direct : Windows uniquement".into())
}

#[cfg(not(windows))]
pub fn stop() {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::tests::{eth_ipv4_tcp, eth_ipv4_udp};

    #[test]
    fn live_state_keeps_recent_and_rate() {
        let mut st = LiveState::default();
        let syn = eth_ipv4_tcp([10, 0, 0, 2], [140, 82, 112, 3], 50000, 443, 0x02, b"");
        st.feed(1, &syn);
        st.feed(1, &syn); // doublon ignoré
        let dns = eth_ipv4_udp([10, 0, 0, 2], [8, 8, 8, 8], 50001, 53, &[0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        st.feed(1, &dns);
        st.tick();
        assert_eq!(st.recent.len(), 2);
        assert_eq!(st.recent[0].info, "SYN");
        assert_eq!(st.recent[1].info, "requête example.com");
        assert_eq!(st.recent[1].proto, "DNS");
        assert_eq!(st.rate.len(), 1);
        let dir = std::env::temp_dir().join(format!("cubic-live-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("live.json");
        write_snapshot(&f, &st, 3, 30, true, false);
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        assert_eq!(v["packets"], 2);
        assert_eq!(v["recent"].as_array().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }
}
