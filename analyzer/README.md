# CODESYS V3 Zeek analyzer

The Zeek package: the Spicy analyzer in this folder (`codesys.spicy`,
`codesys.evt`, `zeek_codesys.spicy`) and the detection scripts in `scripts/`.
For an overview, the motivation and a quick start, see the
[top-level README](../README.md). Paths below are relative to the repository
root.

## What it parses

| Transport | Port(s) | Analyzer |
|-----------|---------|----------|
| Block driver over TCP (`00 01 17 e8` + length) | 11740–11743/tcp | `CODESYS_TCP` |
| Schneider M2xx block driver (BE length) | 1105/tcp | `CODESYS_SE` |
| Block driver over UDP | 1740–1743/udp | `CODESYS_UDP` |
| CODESYS gateway (tunnels the service layer) | 1217/tcp | `CODESYS_GATEWAY` |

The ports are only defaults. Content signatures (`scripts/dpd.sig`) find the
block driver, the gateway, the Schneider framing and UDP datagrams on any
port. An analyzer then confirms only on a valid datagram or gateway frame.

Layers:
1. **Router datagram:** hop count, addressing and node addresses.
2. **Name service:** device identity.
3. **Channel layer:**
   - open, close, ack and keepalive messages;
   - data frames, with continuation frames reassembled and the CRC checked.
4. **Service header:** group, command and session handle.
5. **Tags:** decoded from the LEB128 tag tree.

Gateway commands are decoded as well:
- `RESOLVE`, the gateway's network scan: the nodes it reports go to `codesys_device.log`.
- `OPEN_CHANNEL`: the target node address is attached to every service
  tunnelled through that channel (`target_node`).

CmpSecureChannel (TLS) payloads are recognized and counted, not decrypted.

The protocol is not trusted. Framing is length-delimited, and every inner
layer is decoded with bounds checks. A malformed datagram becomes an anomaly
event instead of a parse failure, so a connection keeps being analyzed after
bad input.

## Logs

| Log | One row per | Highlights |
|-----|-------------|------------|
| `codesys.log` | service transaction (request + reply) | client and device (correct even when the runtime opened a UDP flow), service/command, gateway target node, session, `auth_known` (login state observed; F when the capture started inside a session), logged-in user, result code (`ERR_*`), detail (login user/type, file path, app, PLC shell command, operating mode) |
| `codesys_channel.log` | channel | gateway target node, buffer sizes, open/close reason, closed by, client identity (app, vendor, version, host from SessionCreate), users, login successes/failures, request count, TLS blobs |
| `codesys_device.log` | runtime identity | node/device/vendor name, serial, runtime and target versions (from the name service, GetTargetIdent and gateway RESOLVE; for RESOLVE, `host` is the gateway and `node_address` the runtime) |

Cyclic polling (status, operating mode, monitoring and visualisation reads)
is counted per channel (`polls` in `codesys_channel.log`) instead of being
logged row by row: an online IDE produces about 9 rows a second, so on a
41-minute IDE capture `codesys.log` shrinks from 22,246 rows to 230. Failed
polls are still logged, and detections see every transaction. Set
`CODESYS::log_polling = T` to log them all, or change
`CODESYS::polling_commands`.

Also:
- `software.log` receives `CODESYS::RUNTIME` entries (product version, plus
  the runtime core version when it differs) and `CODESYS::ENGINEERING_TOOL`
  entries from SessionCreate (e.g. "CODESYS V3.5 SP22 Patch 2" → 3.5.22.2).
  The software framework tracks only `Site::local_nets` by default.
- `weird.log`: `codesys_resynchronized` when a TCP stream resumed at the next
  frame after a capture gap or a broken frame.

## Notices

**Always on.** These cover suspicious behaviour:

| Notice | Fires when |
|--------|-----------|
| `CODESYS::Channel_Open` | a channel was opened and closed without any service request (probe or fingerprinting) |
| `CODESYS::Recon_TargetIdent` | a client made a device identify itself (name service or GetTargetIdent) without creating a session |
| `CODESYS::InsecureDevice` | a login was answered `ERR_ACTIVATE_USERMGMT` or `ERR_NO_USERMGMT`, so the device has no user management |
| `CODESYS::UserAdded` | a device user was created on a session with no authenticated user (factory bootstrap or takeover) |
| `CODESYS::Unauthenticated_Control` | a state-changing service succeeded without an authenticated user |
| `CODESYS::Password_Guessing` / `_Success` | ≥ `guessing_threshold` failed logins (client → device), and a success after them |
| `CODESYS::Weak_Authentication` | a successful plain or XOR login; the password is recoverable from the wire (CVE-2019-9013 class) |
| `CODESYS::Service_Enumeration` | ≥ `enumeration_threshold` unknown-group or unknown-command replies |
| `CODESYS::Discovery_Sweep` | one host sent name-service queries to ≥ `sweep_threshold` devices |
| `CODESYS::Channel_Rejected` | the runtime refused a channel (pool exhausted) |
| `CODESYS::Recon_GatewayResolve` | a client had a gateway scan for runtimes and opened no channel through it within `gateway_scan_window` (5 min) |
| `CODESYS::Gateway_Channel_Refused` | a gateway refused to open a channel to a node (no route, unknown node) |
| `CODESYS::Out_Of_Order_Block` | a client data block arrived while ≥ `ooo_block_threshold` (8) lower blocks of its channel were missing: CVE-2026-127148 out-of-order block store, pre-auth |
| `CODESYS::Protocol_Anomaly` | CRC mismatch, broken tags, oversize or inconsistent datagrams, ... |
| `CODESYS::Unauthorized_Engineering_Host` | a login or change came from outside `CODESYS::engineering_hosts` (only when that set is configured) |

**Critical changes, always on.** Some changes replace, remove or halt the
control program: App download / online change / delete / stop / reset, and
Device reset-origin. These raise `Program_Change` or `PLC_State_Change` even
on an authenticated session. To trim the list, redef `CODESYS::critical_changes`
(a set of `[group, command]`); an empty set turns them off.

**Opt-in change tracking.** Set `redef CODESYS::notice_changes = T;` to also
raise these for authenticated sessions:
- `PLC_State_Change`: start, stop, reset, operating mode, reset origin, delete app
- `Program_Change`: download, online change, boot project
- `Program_Read`: application content uploaded from the device
- `Debug_Activity`: breakpoints, set next statement, single cycle, traces
- `Variable_Write`: variable write or force
- `User_Management_Change`: user, group or rights changes, credential-store export
- `Config_Change`: settings, certificates, I/O binding, licensing
- `File_Change`: file written, deleted or renamed on the device
- `PLC_Shell_Command`

Apart from the critical subset, these are routine engineering work, so they
are off by default. Every one of
them is in `codesys.log` regardless.

## Encrypted traffic

CODESYS can wrap the service layer in TLS (CmpSecureChannel, "encrypted
communication" in the device settings). The router and channel layers around
it stay readable, so encryption hides what a client does but not who it is:

| Still visible | Hidden inside TLS |
|---------------|-------------------|
| Device identity and versions from the name service (`codesys_device.log`, `software.log`), `Discovery_Sweep`, `Recon_TargetIdent` | Logins and users: `Password_Guessing`, `Weak_Authentication`, `InsecureDevice`, `UserAdded` |
| Which host opens channels to which device, when and for how long (`codesys_channel.log`; `secure_blobs` counts the TLS records) | Every service: downloads, start/stop, variable and file writes. `codesys.log` has no rows for an encrypted channel |
| Gateway scans and channel opens (`Recon_GatewayResolve`, `Gateway_Channel_Refused`) | `Unauthenticated_Control`, `Program_Change`, `PLC_State_Change`, the opt-in change notices, `Service_Enumeration` |
| Channel-layer attacks: `Out_Of_Order_Block`, `Channel_Rejected`, framing anomalies | `Unauthorized_Engineering_Host`, which needs a login or change to fire |

The package does not decrypt anything. What this means in practice:
- **Turn encryption on anyway.** It keeps passwords and programs off the wire,
  which matters more than what the monitor loses.
- **Optional encryption is the client's choice.** On a device where it is
  optional, an attacker can pick TLS to hide their actions. Know which of your
  engineering stations use it, and look at encrypted channels
  (`secure_blobs > 0`) from any other host.
- **Check channel clients yourself.** `Unauthorized_Engineering_Host` cannot
  fire on an encrypted channel, so compare the clients in
  `codesys_channel.log` with your engineering hosts.

## Configuration

```zeek
redef CODESYS::engineering_hosts = { 10.10.5.0/24 };    # enable the allowlist notice
redef CODESYS::notice_changes = T;                      # change tracking
redef CODESYS::guessing_threshold = 5;                  # failed logins / guessing_interval
redef CODESYS::ports_tcp += { 20000/tcp };              # label a non-standard port (signatures find it anyway)
```

The full list of options is in `scripts/detect.zeek` and `scripts/main.zeek`.

## Robustness

The parser treats every field as attacker-controlled:
- A reply only answers the request whose sequence number it acknowledges
  (gateway: its handle), and a frame whose direction flag disagrees with the
  side that sent it is dropped as an anomaly. Forged replies, logins and
  closes cannot hide guessing or fake a login.
- Login mode and type come from top-level tags only. A login whose tags
  overflow the tag limit still counts, and raises an anomaly.
- State is bounded: 2 MB per reassembled message (linear cost), 64 messages
  in reassembly, `max_channels` (64) channels and `max_pending` (256) open
  requests per connection.

## Clusters

Detections that count across connections (password guessing, enumeration,
discovery sweeps, gateway scans) run on the manager: workers publish their
observations with `Cluster::publish`, because a cluster spreads one
attacker's connections over several workers.
`tools/cluster_test.py` runs traces through a local manager plus N workers,
split by flow, with the Broker backend. Without this, a 2-worker cluster
missed four of these detections and raised a false gateway-scan alert.

## Install

### Docker image

`ghcr.io/f0rw4rd/cod3-zeek` is Zeek with this package built in. Its entry
point takes captures relative to `/data` and writes the logs of
`NAME.pcapng` to `NAME_logs/` next to it:

```sh
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD":/data ghcr.io/f0rw4rd/cod3-zeek a.pcapng b.pcap
docker run --rm -v "$PWD":/data ghcr.io/f0rw4rd/cod3-zeek a.pcapng -- CODESYS::notice_changes=T
docker run --rm --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
    -v "$PWD":/data ghcr.io/f0rw4rd/cod3-zeek -i eth1      # live, logs in live_logs/
```

Arguments after `--` go to Zeek: option redefs, or your own scripts in the
mounted folder. `docker build -t cod3-zeek .` builds the image locally from
the `Dockerfile` in the repository root. A GitHub workflow builds it, checks
it against the example capture and publishes it for every version tag.

### Zeek package

```sh
zkg install https://github.com/f0rw4rd/cod3-zeek   # builds the analyzer with spicyz, runs the tests
zeek -r trace.pcap cod3-zeek                       # or: @load packages (in local.zeek)
```

You need Zeek ≥ 7.2 with Spicy support (`spicyz`), a C++ compiler and the
libpcap headers (tested with 7.2.0, 7.2.2, 8.0.4 and 9.0.2; 7.1 lacks the
UTF-16 charset the analyzer uses).

## Develop without a local Zeek

Zeek runs in Docker. `docker/Dockerfile` adds g++ to `zeek/zeek:lts`, which
`spicyz` needs.

```sh
tools/run-zeek.sh build                                   # -> build/codesys.hlto
tools/run-zeek.sh zeek -r testing/Traces/...pcapng        # run with the package loaded
tools/run-zeek.sh python3 tools/check_expected.py         # regression run
```

### Tests

The trace corpus is kept outside this repository, because captures carry
network identities. `tools/run-checks.sh` copies it into the ignored
`testing/Traces/` (default source `../cod3-captures/testing/Traces`, or set
`CAPTURES_DIR`) and runs the checks; `tools/anonymize_pcap.py` rewrites
addresses and names in a capture before it is shared.

`testing/Traces/<section>/<name>.pcapng` traces come with a sidecar
`<name>.json` that records how the trace was made and what it should raise.
`tools/check_expected.py` runs every trace and requires the set of notice
types to equal the sidecar's `expected_notices` exactly. Sidecars without that
key are only reported. Any analyzer violation, and any warning or error in
`reporter.log`, fails the run. A sidecar may also name the expected notice
source (`expected_notice_src`).

Further test tools:
- `tools/gen_synthetic.py` regenerates `testing/Traces/90-synthetic/`, the
  crafted traces for detections, malformed input and evasion attempts
  (`eva_*`).
- `tools/fuzz.py` mutates the payloads of every trace and reports crashes,
  hangs and script errors (findings go to `build/fuzz/`).
- `tools/cluster_test.py` is described under Clusters.
