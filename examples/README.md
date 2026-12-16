# Example capture

`engineering_file_download.pcapng` is a short, benign engineering session
against a CODESYS Control for Linux SL 4.22 runtime in a container:

1. the CODESYS IDE (V3.5 SP22 Patch 2) creates a session and logs in as
   `admin` (asymmetric login);
2. it switches the runtime to debug mode;
3. it writes a 16 KiB file to `$PlcLogic$` in 1 KiB chunks;
4. it logs out.

Addresses, MACs and host names are anonymized. The capture raises no
notices, so it shows what normal engineering traffic looks like in
`codesys.log`, `codesys_channel.log` and `codesys_device.log`.

```sh
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD/examples":/data ghcr.io/f0rw4rd/cod3-zeek engineering_file_download.pcapng
```
