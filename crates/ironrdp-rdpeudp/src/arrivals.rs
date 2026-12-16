//! When the latest data packets reached the socket, for the timestamps the
//! acknowledgments carry.
//!
//! The sender measures one-way delay from these: [MS-RDPEUDP2] 2.2.1.2.1 has an
//! Acknowledgment carry the receive time of the packet it names, and the receive
//! times of the packets just below it in `delayAckTimeAdditions`; 2.2.1.2.6 has
//! an Acknowledgement Vector carry the receive time of the highest packet it
//! newly acknowledges. Windows App's sender (rdpnanoTransport's
//! `UDPFlowCtlOutbound::ProcessAck` / `ProcessAckVector`) takes one delay sample
//! per timestamp, and shrinks its congestion window when the delay grows, so a
//! timestamp that belongs to another packet, such as a retransmission that
//! filled a hole long after the packet the acknowledgment names, reads as
//! queueing delay.
//!
//! [MS-RDPEUDP2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpeudp2/

use alloc::collections::VecDeque;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::time::MonotonicInstant;

/// How many arrivals are kept: the highest packet, the 15 delayed ACKs the
/// payload has room for, and enough beyond for an acknowledgment vector whose
/// top lags behind.
const CAPACITY: usize = 64;

/// `numDelayedAcks` is a 4-bit field.
const MAX_DELAYED_ACKS: u64 = 15;

/// `delayAckTimeScale` is a 4-bit field.
const MAX_SCALE: u32 = 15;

/// The receive times of the latest new data packets, dummies included.
#[derive(Debug, Default)]
pub(crate) struct Arrivals {
    recent: VecDeque<(u64, MonotonicInstant)>,
    /// The highest sequence number received, and when, kept apart from
    /// `recent`: retransmissions filling a large hole push it out of there.
    highest: Option<(u64, MonotonicInstant)>,
    /// The highest sequence number an acknowledgment has gone out for.
    acknowledged_through: Option<u64>,
}

/// The `delayAckTimeAdditions` of an Acknowledgment payload, with their scale.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DelayedAcks {
    pub(crate) scale: u8,
    pub(crate) additions: Vec<u8>,
}

impl Arrivals {
    /// Records that the new packet `seq` arrived `at`.
    pub(crate) fn record(&mut self, seq: u64, at: MonotonicInstant) {
        if self.recent.len() == CAPACITY {
            self.recent.pop_front();
        }
        self.recent.push_back((seq, at));
        if self.highest.is_none_or(|(highest, _)| seq > highest) {
            self.highest = Some((seq, at));
        }
    }

    /// When the packet `seq` arrived, if it is one of the latest.
    pub(crate) fn arrival(&self, seq: u64) -> Option<MonotonicInstant> {
        if let Some((highest, at)) = self.highest
            && highest == seq
        {
            return Some(at);
        }
        self.recent
            .iter()
            .rev()
            .find(|(recorded, _)| *recorded == seq)
            .map(|(_, at)| *at)
    }

    /// Notes that an acknowledgment covering everything through `seq` went out.
    pub(crate) fn acknowledged(&mut self, seq: u64) {
        if self.acknowledged_through.is_none_or(|through| seq > through) {
            self.acknowledged_through = Some(seq);
        }
    }

    /// The receive times of the packets just below `seq`, as the time between
    /// each and the next ([MS-RDPEUDP2] 3.1.5.6), most recent first.
    ///
    /// Only packets not acknowledged yet are listed, which are the ones the
    /// sender can take a sample from, and they stop at the first one that is
    /// unknown or arrived after the packet above it: the additions are
    /// unsigned. The scale is the smallest that fits every gap in a byte; the
    /// gaps are rounded down, as in the specification's example (4.4.3).
    ///
    /// [MS-RDPEUDP2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpeudp2/
    pub(crate) fn delayed_acks(&self, seq: u64) -> DelayedAcks {
        let Some(mut later) = self.arrival(seq) else {
            return DelayedAcks::default();
        };

        let mut gaps = Vec::new();
        for below in (1..=MAX_DELAYED_ACKS).map_while(|distance| seq.checked_sub(distance)) {
            if self.acknowledged_through.is_some_and(|through| below <= through) {
                break;
            }
            let Some(earlier) = self.arrival(below) else {
                break;
            };
            if earlier > later {
                break;
            }
            let gap = later.as_micros() - earlier.as_micros();
            if gap > 0xFF << MAX_SCALE {
                break;
            }
            gaps.push(gap);
            later = earlier;
        }

        let largest = gaps.iter().copied().max().unwrap_or(0);
        let scale = (0..=MAX_SCALE)
            .find(|scale| largest >> scale <= 0xFF)
            .unwrap_or(MAX_SCALE);

        DelayedAcks {
            scale: u8::try_from(scale).expect("4-bit scale"),
            additions: gaps
                .into_iter()
                .map(|gap| u8::try_from(gap >> scale).expect("the scale fits every gap in a byte"))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(micros: u64) -> MonotonicInstant {
        MonotonicInstant::from_micros(micros)
    }

    /// The example of [MS-RDPEUDP2] 4.4: three packets received at 0x12345578,
    /// 0x12345789 and 0x12345830 µs give a scale of 2 and the additions 0x29, 0x84.
    #[test]
    fn delayed_acks_match_the_specification_example() {
        let mut arrivals = Arrivals::default();
        arrivals.record(0x2468_1355, at(0x1234_5578));
        arrivals.record(0x2468_1356, at(0x1234_5789));
        arrivals.record(0x2468_1357, at(0x1234_5830));

        assert_eq!(
            arrivals.delayed_acks(0x2468_1357),
            DelayedAcks {
                scale: 2,
                additions: vec![0x29, 0x84],
            }
        );
    }

    #[test]
    fn delayed_acks_stop_at_what_was_already_acknowledged() {
        let mut arrivals = Arrivals::default();
        for seq in 1..=5 {
            arrivals.record(seq, at(seq * 100));
        }
        arrivals.acknowledged(3);

        assert_eq!(
            arrivals.delayed_acks(5),
            DelayedAcks {
                scale: 0,
                additions: vec![100],
            }
        );
    }

    /// A retransmission filling a hole arrives after the packets above it.
    #[test]
    fn delayed_acks_stop_at_a_packet_that_arrived_late() {
        let mut arrivals = Arrivals::default();
        arrivals.record(1, at(100));
        arrivals.record(3, at(200));
        arrivals.record(4, at(300));
        arrivals.record(2, at(50_000));

        assert_eq!(arrivals.delayed_acks(4).additions, [100]);
        assert_eq!(arrivals.arrival(4), Some(at(300)));
    }

    #[test]
    fn delayed_acks_hold_at_most_fifteen() {
        let mut arrivals = Arrivals::default();
        for seq in 1..=40 {
            arrivals.record(seq, at(seq * 10));
        }

        assert_eq!(arrivals.delayed_acks(40).additions, [10; 15]);
    }

    #[test]
    fn the_scale_fits_the_largest_gap() {
        let mut arrivals = Arrivals::default();
        arrivals.record(1, at(0));
        arrivals.record(2, at(40_000));
        arrivals.record(3, at(40_300));

        assert_eq!(
            arrivals.delayed_acks(3),
            DelayedAcks {
                scale: 8,
                additions: vec![1, 156],
            }
        );
    }

    /// Retransmissions filling a large hole push the highest packet out of the
    /// recent ones, and its receive time is still the one acknowledgments carry.
    #[test]
    fn the_highest_arrival_outlives_the_recent_ones() {
        let mut arrivals = Arrivals::default();
        arrivals.record(1_000, at(7));
        for seq in 0..100 {
            arrivals.record(seq, at(1_000 + seq));
        }

        assert_eq!(arrivals.arrival(1_000), Some(at(7)));
        assert_eq!(arrivals.arrival(10), None);
        assert_eq!(arrivals.arrival(99), Some(at(1_099)));
    }
}
