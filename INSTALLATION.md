# Installation

## Hardware

ESP32-2432S028R (CYD), 320x240 TFT, USB data cable and optional microSD card. The documented SD chip select is GPIO 5.

## Prebuilt firmware

Download the merged binary from [releases](https://github.com/ATOMNFT/NetMole/releases). The merged image starts at offset 0x00000000. The [browser flasher](https://atomnft.github.io/NetMole/flash0.html) requires a desktop browser supporting Web Serial, such as Chrome or Edge. Back up existing flash settings before installation; the manifests enable an erase prompt.

## Arduino source

Open NetMole/NetMole.ino with all accompanying headers in the same folder. Install ESP32 Arduino core 2.0.10 and TFT_eSPI. Select Lolin D32, Default partition scheme and the documented 80 MHz frequency setting. The exact frequency menu and TFT_eSPI setup should be checked against your board and IDE.

Configure TFT_eSPI for your specific CYD revision, including its display driver, SPI pins, backlight and rotation. The repository does not currently ship a verified TFT_eSPI User_Setup.h; do not assume pin mappings from another CYD revision.

Use a compatible microSD card and verify the SD status on boot. Keep the default passive operation and use only networks you own or are authorized to monitor.

## Release checksums

The following SHA-256 digests are reported by GitHub for the release assets:

| Version | SHA-256 |
|---|---|
| v1.0.0 | `748601e6ada1f0654f3010e2ad37482e1f032d851a1ebe7ac669453876ccc882` |
| v1.0.1 | `45336ea04ecb8636ba4ed4c44f981324e79a4c38fc37dbb324d634741be609ad` |

On Windows, use Get-FileHash with SHA256 to compare your downloaded file. These are release-asset digests, not independently computed hashes of the web copies.
