//! Deciding what to do with a NIC's hardware timestamping configuration.
//!
//! The configuration (`SIOCGHWTSTAMP`/`SIOCSHWTSTAMP`) is device-wide: other programs on the
//! host, `ptp4l` above all, rely on it. rawether reads it first and never lowers it: a receive
//! filter that already stamps frames and a transmit mode that already stamps (on, or a one-step
//! PTP mode) are used as they are. Only a NIC that stamps nothing in a direction is switched on,
//! with the widest setting its driver accepts: many cards stamp PTP frames but not every frame.

#![forbid(unsafe_code)]

/// `HWTSTAMP_FILTER_NONE` (`<linux/net_tstamp.h>`).
pub(crate) const FILTER_NONE: i32 = 0;
/// `HWTSTAMP_FILTER_ALL`.
pub(crate) const FILTER_ALL: i32 = 1;
/// `HWTSTAMP_FILTER_PTP_V2_EVENT`: PTPv2 event messages, over Ethernet or UDP.
pub(crate) const FILTER_PTP_V2_EVENT: i32 = 12;
/// `HWTSTAMP_TX_OFF` and `HWTSTAMP_TX_ON`. Values above ON are one-step PTP modes, which stamp
/// as well and are left alone.
pub(crate) const TX_OFF: i32 = 0;
pub(crate) const TX_ON: i32 = 1;

/// A NIC's timestamping configuration (`struct hwtstamp_config`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Current {
    pub flags: i32,
    pub tx_type: i32,
    pub rx_filter: i32,
}

/// The configurations to try on a NIC that reads as `c`, best first, when hardware stamps are
/// wanted for received (`rx`) and/or transmitted (`tx`) frames. Empty if it already stamps what
/// was asked for. Each only raises the receive filter from none and the transmit mode from off.
pub(crate) fn candidates(c: Current, rx: bool, tx: bool) -> Vec<Current> {
    let filters: &[i32] = if rx && c.rx_filter == FILTER_NONE {
        &[FILTER_ALL, FILTER_PTP_V2_EVENT, FILTER_NONE]
    } else {
        &[c.rx_filter]
    };
    let modes: &[i32] = if tx && c.tx_type == TX_OFF { &[TX_ON, TX_OFF] } else { &[c.tx_type] };
    modes
        .iter()
        .flat_map(|&tx_type| filters.iter().map(move |&rx_filter| Current { tx_type, rx_filter, ..c }))
        .filter(|w| *w != c)
        .collect()
}

/// Which stamps the NIC delivers with configuration `c`, for what was wanted: `(rx, tx)`.
pub(crate) fn effective(c: Current, rx: bool, tx: bool) -> (bool, bool) {
    (rx && c.rx_filter != FILTER_NONE, tx && c.tx_type != TX_OFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Threat model T-12: for every configuration and request, each candidate keeps the flags,
    /// raises only what was off and was asked for, and the first one stamps everything asked for.
    #[test]
    fn the_nic_configuration_is_never_lowered() {
        for (rx, tx) in [(false, false), (true, false), (false, true), (true, true)] {
            for flags in [0, 1] {
                for tx_type in 0..=3 {
                    for rx_filter in 0..=15 {
                        let c = Current { flags, tx_type, rx_filter };
                        let tried = candidates(c, rx, tx);
                        for w in &tried {
                            assert_ne!(*w, c);
                            assert_eq!(w.flags, flags);
                            assert!(w.rx_filter == rx_filter || (rx && rx_filter == FILTER_NONE), "{w:?}");
                            assert!(w.tx_type == tx_type || (tx && tx_type == TX_OFF), "{w:?}");
                        }
                        let best = tried.first().copied().unwrap_or(c);
                        assert_eq!(effective(best, rx, tx), (rx, tx), "everything asked for is stamped");
                    }
                }
            }
        }
    }

    /// A card that refuses to stamp every frame is asked for PTP frames next, and transmit
    /// stamps are not given up with the receive filter.
    #[test]
    fn a_nic_that_stamps_only_ptp_is_asked_for_ptp() {
        let off = Current { flags: 0, tx_type: TX_OFF, rx_filter: FILTER_NONE };
        let tried: Vec<_> = candidates(off, true, true).iter().map(|c| (c.rx_filter, c.tx_type)).collect();
        assert_eq!(
            tried,
            [
                (FILTER_ALL, TX_ON),
                (FILTER_PTP_V2_EVENT, TX_ON),
                (FILTER_NONE, TX_ON),
                (FILTER_ALL, TX_OFF),
                (FILTER_PTP_V2_EVENT, TX_OFF),
            ]
        );
        let ptp4l = Current { flags: 0, tx_type: TX_ON, rx_filter: FILTER_PTP_V2_EVENT };
        assert!(candidates(ptp4l, true, true).is_empty(), "already stamping: nothing is written");
    }
}
