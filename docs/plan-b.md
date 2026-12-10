# Plan B — internet at home with zero budget, zero devices, rare campus access

Constraints as stated by the owner: no money, no spare or borrowable hardware,
no device that can stay on campus, rarely physically on campus, and a paid
data window of roughly **1 GB that expires after 1 hour per day**.

## Why the campus tunnel (Plan A) is parked

Bytes are only free when they physically travel over campus Wi-Fi. Any path
that starts at home — a university VPN, a free cloud egress, a CI runner —
still carries every byte over the paid mobile link. Free bytes require a
device *on* campus Wi-Fi, and no device can stay there today. This is physics
and logistics, not a coding problem; no language (including Rust) changes it.

Plan A reactivates instantly when any of these change: a borrowed Android
phone (run `scripts\plan-a-phone.ps1` — zrok rendezvous, decision D13 in
`HANDOFF.md`; it assembles the phone package), a university-provided host, or
a classmate's idle device. The tunnel code is fully validated and waiting.

## Plan B architecture

The daily 1 GB window is the asset. Make every kilobyte count, and seed an
offline library so home usage needs no data at all:

```text
1-hour window opens (phone hotspot)
   -> scripts\burst.ps1
        connectivity gate (204 probe)
        prioritized queue: research > course material > news > video
        hard budgets: 850 MB / 50 min; curl -C - resumes across windows
        honest report: run\burst\<stamp>\report.md
   -> offline library (consume at home, zero data):
        Kiwix ZIM packs (Wikipedia, Wikiquote, Stack Overflow dev),
        OpenStax / OER textbooks, saved HTML readings,
        yt-dlp worst-quality videos queued across days
```

### Using the burst orchestrator

Edit `run\burst\queue.txt` (created on first run), then:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\burst.ps1 -Plan   # dry run, no data
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\burst.ps1         # live window
```

Queue lines: `priority|kind|url|outdir|extra` with kinds `file`, `page`, `yt`.
Items too big for the remaining budget are partially downloaded and resumed in
the next window. The report never counts a skip as a pass.

### Hotspot discipline (protect the window)

The governor only counts bytes the script itself downloads — Windows
background traffic can eat the bundle silently. During the window:

- Set the hotspot Wi-Fi as **metered** in Windows (Settings → Network →
  Wi-Fi → the hotspot's properties → Metered connection) so updates and
  OneDrive hold off.
- Pause OneDrive/Dropbox/Drive sync and close heavyweight apps.
- Keep the phone on its charger; USB tethering (phone plugged into the
  laptop) is steadier than Wi-Fi hotspot and saves phone battery.
- The script stops itself at 850 MB / 50 min — before the 1 GB / 1 hour
  bundle expires.

### If the bundle dies mid-run

Every item is preceded by a free connectivity re-check. The moment the
connection drops, the run stops, the rest of the queue is marked SKIP with
the reason, and every partial download is kept on disk. Rerunning the same
command in the next window resumes files from the exact byte that was
reached; already-complete files are detected and not re-downloaded.
Carriers that throttle instead of cutting only make the run slower; the time
budget still ends it cleanly.

### Reading after the window closes (local browsing)

`viaduct shelf` is a loopback-only local portal over everything the bursts
fetched: an index of every saved page, file and report, plus full-text
search — a real browsing experience with zero connectivity:

```powershell
go build -o dist\viaduct-shelf.exe .\cmd\viaduct-shelf
.\dist\viaduct-shelf.exe            # serves http://127.0.0.1:8790
```

For reference-scale offline reading, Kiwix serves full Wikipedia and Stack
Overflow ZIM packs at localhost with a proper search index. Together, the
shelf and Kiwix are what make data expiry mean "switch to the offline web"
rather than "nothing works". Live browsing of *new* pages, however, always
needs data — no tool can change that.

### Seeding the offline library (free, legal)

| Source | What | How it fits |
| --- | --- | --- |
| Kiwix (kiwix.org) | Full Wikipedia, Wikiquote, Stack Overflow, Wikibooks as offline ZIM | Downloaded across several windows once; browse offline forever |
| OpenStax / OER Commons | Free university textbooks (PDF) | One window each |
| Project Gutenberg | 70k public-domain books | Tiny per book |
| yt-dlp queue | Lectures/talks at worst quality | One video per window, resumable |
| Browser stack | uBlock Origin + image-off default + Reader Mode | Stretches live browsing 3–10x inside the window |

Free at zero data: WhatsApp is commonly zero-rated — Meta AI inside WhatsApp
answers research questions for free; useful between windows.

### Unlock asks (zero money, pure asking — templates)

1. **ICT / university host.** Extend the RUNBOOK policy email with one
   paragraph: "Is there any student-accessible Linux server, shell account or
   always-on lab host where I could run a small personal study tool
   (`viaduct agent`) under my own account? It makes one outbound TLS
   connection and no third-party traffic."
2. **Neighbour Wi-Fi share.** "I'm a student living nearby; I can't afford
   data. May I connect my laptop to your Wi-Fi for an hour a day for study
   material? I'll bring my own everything and cause no changes to your setup."
   Even a weak signal reached with the laptop near a shared wall suffices —
   with it, Plan A's client works and `burst.ps1` gets a second daily window.
3. **Classmate's idle phone.** With `deploy/termux/install-agent.sh` the
   favour costs them five minutes: install Termux, run one script. That
   reactivates the entire campus tunnel.

## Status

- `scripts/burst.ps1` — implemented; `-Plan` dry run and a live probe verified.
- Plan A artifacts — validated and parked: `scripts/virtual-hardware.ps1`,
  `scripts/soak.ps1`, `deploy/termux/install-agent.sh`.
- The soak and validation work (see `HANDOFF.md`) continues unchanged; it is
  what makes Plan A a five-minute deployment when hardware appears.
