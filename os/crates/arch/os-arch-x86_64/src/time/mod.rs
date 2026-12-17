//! Dual monotonic clock tracker separating `ActiveOnly` CPU ticks from `IncludeSleep` lease ticks.

pub mod clock;

pub use clock::DualMonotonicClock;
