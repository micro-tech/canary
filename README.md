# Canary files — tripwires that self-report when opened

One Rust binary, zero dependencies. `gen` makes a set of decoy files
carrying a unique token; when one is opened it makes a single HTTP GET
to the `watch` server, which logs **token → location label, time (UTC),
source IP, user-agent** to `alerts.jsonl` and prints the hit.
`report` summarises the log.

This is a tripwire for John's own drives, not malware: no persistence,
no stealth, nothing collected beyond the request itself, and every
file says plainly inside that it is a canary.

## Files in each set (one token per set)

| File                           | Triggers when                                                 | Reliability                                                 |
| ------------------------------ | ------------------------------------------------------------- | ----------------------------------------------------------- |
| `Passwords_and_Keys.html`      | opened in a browser (1px image + fetch)                       | **Best** — fires automatically                              |
| `Banking_Notes.url`            | double-clicked (opens browser to ping URL)                    | Good                                                        |
| `Wallet_Backup.docx`           | opened in Word/LibreOffice _if_ it fetches the external image | Best-effort — Word often blocks/prompts on external content |
| `IMPORTANT_readme.txt`         | reader clicks the link                                        | Manual only                                                 |
| `open_me.bat` / `.ps1` / `.sh` | someone runs the script (curl/Invoke-WebRequest)              | Only if run; AV may flag curl-in-a-bat                      |

No PDF: PDF viewers don't fetch remote resources on open, so a PDF
canary would be a dud. Same reason there's no plain `.txt`/`.md`
auto-ping — text files can't phone home.

**Limits, plainly:** no network = no ping. A hit tells you _which
labelled location_ and roughly _where from_ (IP may be NAT/VPN), not
who. Opening in a sandboxed viewer, or with images/scripts blocked,
may not fire. This catches casual snooping and "found drive plugged
in somewhere", not a careful adversary.

## Build

```
cargo build --release        # ASUS (Windows) and/or R630 (Linux)
```

## 1. Run the watcher somewhere reachable

The watcher must be reachable **from the machine that opens the file**:

- **R630 on the LAN** (catches opens at home):
  ```
  canary watch --bind 0.0.0.0:8788
  ```
  Base URL for generation: `http://192.168.1.168:8788` (use the R630's
  actual LAN IP; a DHCP reservation helps it stay put).
- **KVM / micro-tech.xyz** (catches opens anywhere with internet):
  run the watcher there behind the existing Apache/TLS as a reverse
  proxy, or open port 8788. Base URL: `https://chat.micro-tech.xyz`
  (proxied) or `http://<kvm-ip>:8788`. Plain HTTP is fine — the token
  is the only secret and it's in the URL either way — but HTTPS via
  the proxy is cleaner.
- The Muse sandbox can't host it: nothing on John's LAN or the
  internet can reach in. Cobble jr reads results from the
  `alerts.jsonl` John/Helix surfaces, or a future Helix check can poll
  the R630 log.

Default bind is `127.0.0.1:8788` (local testing only). Health check:
`curl http://HOST:8788/health`.

## 2. Generate one set per location

Unique token per place, so a hit names the place:

```
./canary gen --base-url http://192.168.1.168:8788 --label "ASUS D drive root" --out D:\canary-d
./canary gen --base-url http://192.168.1.168:8788 --label "USB stick in desk" --out E:\canary-usb
./canary gen --base-url http://192.168.1.168:8788 --label "Documents folder" --out D:\Users\johnm\Documents\canary-docs
```

----- copy to 360 -----
scp I:\GitHub\canary\target\release\canaries.jsonl cobble@192.168.1.168:~/helix/canary/canaries.jsonl
-------------------------

Each run appends `token → label` to `canaries.jsonl`. **Copy that
registry to the watcher machine** (same folder as the watcher, or pass
`--registry`). The watcher re-reads it on every hit, so new sets work
without a restart. Keep your own copy of the registry — it's the map
from token to place.

Then scatter/rename the files wherever you want them. Renaming is
fine (the token is inside the file); keep the extensions.

## 3. Check for hits

On the watcher machine:

```
canary report
```

```
2026-12-16T18:51:13Z  "ASUS D drive root"  via=html  ip=192.168.1.55  ua=Mozilla/5.0 ...
1 hit(s) total
```

The watcher also prints hits live to its console. For an actual
_alert_ (vs. checking), Helix can host the watcher itself (micro-tech/bot, `[canary]`
config): hits post to the chat hub as CANARY HIT alerts. See
`docs/canary.md` in the bot repo.

## Test it before scattering

```
canary watch --bind 127.0.0.1:8788
canary gen --base-url http://127.0.0.1:8788 --label "test" --out ./test-set
# open test-set/Passwords_and_Keys.html in Firefox -> watcher prints CANARY HIT
canary report
```

Verified 2026-12-16: 7/7 unit tests; end-to-end gen → watch → curl
(html + gif hits logged with label/IP/UA) → report; generated .docx
is a valid zip.
