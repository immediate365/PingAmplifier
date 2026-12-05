# SAMP-PingAmplifier
 SA:MP PingAmplifier client plugin (.asi)

## Supported versions

| samp.dll | Status |
|---|---|
| 0.3.7-R1 | supported |
| 0.3.7-R2 | supported |
| 0.3.7-R3 | supported |
| 0.3.7-R3-1 | supported |
| 0.3.7-R4 | supported |
| 0.3.7-R5 | supported |
| 0.3.DL | supported |

The version is detected from samp.dll's entry point. On any other version the plugin stays disabled and prints a warning in chat.

## Command

/setampl [amplification]

## Building

Requires Visual Studio 2022 Build Tools with the C++ x86/x64 toolset. Run `build.bat`; the output is `build\PingAmplifier.asi`.
