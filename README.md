# cod3-zeek

A Zeek package for the **CODESYS V3** protocol. CODESYS is the PLC runtime
used by 1000+ device models (WAGO, Schneider, ABB, Festo, ...).

The repository has three parts:
- `analyzer/`: a Spicy analyzer that parses the protocol end to end, from the
  wire up to the service tags;
- `scripts/`: Zeek detection scripts for reconnaissance, insecure devices,
  unauthenticated changes, password guessing and protocol abuse;
- `dissector/`: a Wireshark/tshark dissector for the same protocol.

The analyzer was validated against traces from real engineering sessions,
scripted test clients, public scanners and crafted edge cases.

| Read | For |
|------|-----|
| [`analyzer/README.md`](analyzer/README.md) | the Zeek package: what it parses, logs, notices, encrypted traffic, configuration, install and tests |
| [`dissector/README.md`](dissector/README.md) | the Wireshark dissector |

> **Independent project.** cod3-zeek is not affiliated with, endorsed by or
> supported by CODESYS GmbH, the CODESYS Group or any device vendor. It is a
> third-party, passive network monitor; see [Scope and disclaimer](#scope-and-disclaimer).

## TL;DR

**What it does:** it watches the network traffic of your CODESYS PLCs and
alerts you when someone scans them, guesses passwords or changes a program
without logging in. It only listens and never talks to a PLC.

**What you need:** a copy of the traffic (a mirror port, a network TAP or a
saved `.pcap` file) and Docker. The image contains
[Zeek](https://zeek.org), a free network monitor, with this package built in.

**Try it on a capture.** In the folder that holds your capture, run:

```sh
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD":/data ghcr.io/f0rw4rd/cod3-zeek capture.pcapng
```

The logs go to `capture_logs/`, and the command prints a summary of the
alerts. No capture at hand? [`examples/`](examples/) has a benign
engineering session to try it on.

**Read the results:**
- `notice.log`: the alerts. Start here.
- `codesys.log`: every CODESYS action (logins, downloads, start/stop, ...).
- `codesys_device.log`: your CODESYS devices and their runtime versions.

**Limits:** when CODESYS encryption is on, you still see who talks to which
PLC, but not what they do (see
[Encrypted traffic](analyzer/README.md#encrypted-traffic)).

To monitor a mirror port live, run the image with `--net=host
--cap-add=NET_RAW --cap-add=NET_ADMIN ... -i eth1`, or install the package on
a Zeek sensor (see [Install](analyzer/README.md#install)).

## Why

CODESYS-based PLCs will run vulnerable runtime versions for years. A fix has to
travel from CODESYS to every device manufacturer, who builds and releases new
firmware, and from there into the plants, where an update needs a production
stop, testing and sometimes re-certification. Many devices are never updated.
[PLC2Shell](https://plc2shell.com), for example, describes pre-authentication
remote code execution in the CODESYS Control runtime.

cod3-zeek is for that gap. It watches the network, not the PLC, so it can be
deployed now without touching or restarting a device. It detects attacks on
CODESYS V3 devices whether they are patched or not: reconnaissance, password
guessing, unauthenticated program changes, exploitation of known
vulnerabilities and malformed traffic. Its device inventory also shows which
runtimes still need the patch.

## Scope and disclaimer

- **Independent work.** This project is not made, reviewed, endorsed or
  supported by CODESYS GmbH, the CODESYS Group or any PLC vendor. Do not
  contact them about it; report problems here.
- **Interoperability only.** The protocol description in this repository
  comes from observing network traffic between software and devices the
  authors lawfully run. It contains no vendor source code, firmware or
  documentation.
- **Passive.** The package only reads traffic that Zeek is given. It sends
  nothing to any device and cannot change a PLC.
- **Public vulnerabilities only.** Detections for specific vulnerabilities are
  based on public advisories. Nothing here describes an undisclosed issue.
- **No guarantee.** A missing notice does not mean a network is safe, and a
  notice is a lead to investigate, not proof of an attack. Detection coverage
  ends where the traffic is encrypted (see [Encrypted traffic](analyzer/README.md#encrypted-traffic)). Follow the vendor's security advisories
  and patches; this package does not replace them.
- **No warranty.** The software is provided "as is", without warranty of any
  kind. You are responsible for how you deploy it and for complying with the
  law and your organisation's policies when you monitor a network.

## Trademarks

CODESYS is a registered trademark of CODESYS GmbH. All other product and
company names are trademarks or registered trademarks of their respective
owners. They are used here only to describe interoperability; no
endorsement is implied.

## About

cod3-zeek is developed and maintained by
[Limes Security](https://limessecurity.com), an industrial security company in
Hagenberg, Austria. It complements [PLC2Shell](https://plc2shell.com), Limes
Security's research into the CODESYS Control runtime. The PLC2Shell page has
the published advisories, a version checker for CODESYS runtimes, a vendor
tracker and recommendations for operators and device manufacturers.

Limes Security also runs security assessments and penetration tests of
CODESYS-based devices and OT networks. Report problems with this package here.

## License

BSD 3-Clause; see [`LICENSE`](LICENSE). Copyright (c) 2026 Limes Security GmbH.

<p align="center">
  <a href="https://limessecurity.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/img/limes-security-dark.png">
      <img src="docs/img/limes-security.png" alt="Limes Security" width="240">
    </picture>
  </a>
</p>
