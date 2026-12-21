# Logging

Logging is opt-in and compile-time gated, so a release build without it contains
no log code at all. Enable one of the two backends on the crates you want to
instrument:

- `log` — render records through the `log` crate (hosts, tests, and the embassy
  examples).
- `defmt` — render through `defmt`; the binary must also install a global defmt
  logger. When both backends are enabled, `log` wins.

With neither backend selected, the level macros still type-check and
borrow-check their arguments, but the expansion sits behind a statically false
branch that a release build eliminates, so the build carries no logging cost.
Log argument expressions must be side-effect-free: a backend build evaluates
them, a no-backend build does not.

Packet bytes are dumped once, at the HCI boundary: every command, event, ACL
fragment, and synchronous packet is rendered there. Higher layers log
*decisions* instead of re-rendering the same bytes: why a state machine took a
branch, negotiations and fallbacks, deferred operations and timers, rejections
and drops, and lifecycle transitions. Each record is a single bounded line with
a level, the layer, and decoded fields:

```text
hci rx acl handle=0x0042 first 0201040001104000
l2cap: channel opened cid=0x0041 auto_accept=false
hfp: codec selected codec=0x02
avdtp: command deferred another signaling transaction is in flight
rfcomm: frame rejected bad frame check sequence
```

Records carry one of five levels: `ERROR` (an invariant was violated), `WARN`
(malformed input, drop, rejection, timeout, retry, security block), `INFO`
(link/channel/session/stream up or down, codec selected), `DEBUG` (state-machine
decision, negotiation, deferral), and `TRACE` (byte-level detail, in practice
the HCI packets). The backend receives the level, so a `log` or `defmt` logger
can filter or format by severity; the bundled host loggers print the rendered
line.

Call sites use the level macros from `bt_core`, imported directly like the
`log` crate's macros:

```rust
use bt_core::{debug, info, warn};

info!("l2cap", "channel opened", u16("cid", cid), bool("auto_accept", auto_accept));
warn!("rfcomm", "frame rejected", text("bad frame check sequence"));
debug!("hfp", "slc step", |line| {
    line.bool("three_way", true);
    line.text("after AT+CMER");
});
```

Each level macro takes the layer and message followed by either a compact list
of `Line` field calls (`text`, `bool`, `dec`, `u8`, `u16`, `u32`, `hex`) or a
closure for conditional bodies. A call with no fields is just
`info!("runner", "initializing stack")`. Secrets are redacted at the call
sites: an HCI event carrying a link key or passkey, or an HCI command replying
with a link key, PIN, passkey, or OOB data, logs `<redacted>` instead of its
parameters.

The examples and both test harnesses install a `log` logger when `BT_LOG` is
set. `BT_LOG` takes a global level plus optional per-module overrides, where a
module name matches the record's layer as a prefix:

```sh
BT_LOG=trace                                  # every record
BT_LOG=info,l2cap=debug                       # info everywhere, debug for L2CAP
BT_LOG=off,hci=trace,rfcomm=warn              # only those two modules
BT_LOG=avdtp cargo run -p examples-embassy-linux --example audio_source --features log -- 0
BT_LOG=l2cap cargo test -p bt-classic-tests --features log -- --nocapture
```

Levels are `error`, `warn`, `info`, `debug`, `trace`, and `off`; `all` and `1`
mean `trace`. A bare module name enables every level for that module. HCI packet
records are ordinary `trace!` records with the `hci` target, so they are
selected like any other module.

## Known pitfalls

- **Logging is compile-time gated:** the level macros (`error!`, `warn!`,
  `info!`, `debug!`, `trace!`) are always defined in `bt-core`, and their shared
  `log_at!` expansion has two cfg-selected definitions: the backend version
  renders and emits a record, while the no-backend version places the same
  grammar behind `if false` so the arguments are still type-checked, borrow-
  checked, and considered used, yet a release build eliminates the branch.
  `#[cfg]` inside a single `macro_rules!` body would be resolved against the
  *calling* crate, hence the two definitions. `record` and `emit` are compiled
  only with a backend. Core call sites import the same macros, so they are
  unconditional too. The backend is the feature: `log` renders through the
  `log` crate, `defmt` through defmt, and `log` wins when both are on (which is
  what `--all-features` does). Log argument expressions must be side-effect-free
  because a backend build evaluates them.
- **Log call-site shape:** import the level macros directly
  (`use bt_core::{debug, info, warn};` or `use crate::{debug, info,
  warn};` inside the core) and call them as `info!("l2cap", "channel opened",
  u16("cid", cid), bool("auto_accept", auto_accept))`. The macro renders
  `layer: what`; the remaining arguments are `Line` method calls
  (`text`/`bool`/`dec`/`u8`/`u16`/`u32`/`hex`). A call with no fields is just
  `info!("runner", "initializing stack")`. Use the closure form
  (`info!("layer", "what", |line| { ... })`) only for conditional or looped
  bodies; do not use `|_line| {}` for empty records. Import only the levels a
  module uses, or `-D warnings` rejects the unused rest. These names shadow the
  `log` crate's macros when both are imported; qualify backend calls as
  `log::info!` if a module needs both.
- **Log contents:** packet bytes are dumped only at the HCI boundary; do not
  add another hex dump of the same packet at L2CAP, SDP, RFCOMM, HFP, AVCTP,
  OBEX, HIDP, or RTP. Log instead why a branch was taken, a negotiation outcome
  or fallback, a deferred operation or timer, a rejection or drop reason, and a
  lifecycle transition. Levels are `ERROR` for invariant failures, `WARN` for
  malformed input/drops/rejections/timeouts/retries/security blocks, `INFO` for
  link/channel/session/stream up or down and codec selection, `DEBUG` for
  state-machine decisions and negotiations, and `TRACE` for byte-level detail.
- **Log secrets:** never render HCI parameters directly. The HCI call sites use
  `trace!` with `hci::event::carries_secret` and `Command::carries_secret` and
  print `<redacted>` for link keys, PINs, passkeys, and OOB data. A new
  secret-carrying command or event needs a matching entry in those predicates.
- **Log record size:** `log::Line` is a fixed `LINE_LEN` buffer; hex dumps are
  truncated at a byte boundary and end with `..`. SCO records log the packet
  length, the owning handle, and the packet's `Instant` (`us=`): the timestamp
  is what makes the codec pacing visible in a trace. Sample bytes are never
  logged.
- **Logging tests:** host log output needs the harness feature, not just the
  environment variable: `BT_LOG=<level>[,<module>=<level>...] cargo test
  -p bt-classic-tests --features log ...` and
  `cargo test -p bt-classic-interop-tests --features log ...`.
