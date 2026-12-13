# Rust re-implementation wf-api-helper

Credits to [Sainan](https://github.com/Sainan/warframe-api-helper) for original code. Vibecoded with Rust.

Just `cargo run`. Works on Proton, needs a test with Windows

## Usage

```sh
wf-api-rust                 # save inventory.json & lastData.dat in the working directory
wf-api-rust serve [ADDR]    # HTTP endpoint, default 127.0.0.1:8742
```

`serve` answers `GET /inventory` (the raw `inventory.php` JSON) and `GET /health`
(`{"game_running": bool}`). The token found by the first request is reused, so later
requests skip the memory scan; it is scanned again when the game logs in again.
Errors are `{"error": "...", "code": N}`, where `N` is the CLI exit code
(1 game not running, 2 can't open process, 3 token not found, 4 memory read denied,
5 request failed, 6 invalid response). Only `Host: localhost`/loopback (or the bound
IP) is accepted, so web pages can't read it through DNS rebinding.

`GET /log?after=N` streams the game's log lines live (EE.log itself reaches the disk
~10 s late): the Windows build listens to the game's `OutputDebugString` output, as
DebugView does. It answers `{"next": N, "missed": bool, "lines": [...]}`; poll again
with `after=<next>` for newer lines. `missed` means some were dropped (more than
10 000 behind, or the server restarted). Only the game's own lines are returned.
On Linux builds, and when another debug-output listener such as DebugView is
running, it answers 503 (on Linux, use `PROTON_LOG=1` instead).

On Linux, reading game memory needs `sudo setcap cap_sys_ptrace+ep wf-api-rust` or
`kernel.yama.ptrace_scope=0`.

## Wine / CrossOver

Run the **Windows** build (`wf-api-windows.exe`) inside the same bottle/prefix as the
game, e.g. CrossOver's "Run Command" or `WINEPREFIX=<prefix> wine wf-api-windows.exe serve`.
It reads the game through wineserver like on Windows, and Wine's sockets are the
host's, so native tools on macOS/Linux reach it at `http://127.0.0.1:8742/inventory`.

The library (`src/lib.rs`) is shared with [FluffyFrame](https://github.com/FluffyPunk/FluffyFrame)'s `wf-api` crate.

# Feedback

If you find me somewhere with alias `fluffypunk` or `ttv_FluffyPunk`, there are chances that's me. So if you have some questions or feedback, hit me up

# Disclaimer

This project is not affiliated with Digital Extremes, every asset belongs to them and blah-blah-blah. (DE, don't sue us, we're just your community who tries making game more comfortable) 
