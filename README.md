# Hold to Park

**Park your car from your phone: it moves only while your finger holds the button, and nothing on the network side can keep it moving.** This repository is the car side, running on QNX 8.0.

Demo video: (YouTube link to be added)

## The problem

More and more cars can be moved from a phone while the owner stands outside, for example into a garage too narrow to open the doors. If the phone link lags or the app freezes, the car can keep rolling. In January 2025, US regulators opened an investigation into 2.6 million cars after phone-controlled moves hit posts and parked cars. They noted that users had too little time to stop the car by releasing the app button.

## What it does

The driver holds a button on a phone page. While it is held, the phone asks the car for a fresh nonce every 80 ms and answers it with a token signed with the key the two share from pairing. The car creeps only while valid tokens keep arriving. It ends one of two ways: parked at the spot, or braked within 300 ms of the last valid token.

- **What "braked" means here:** the brake is *commanded* within 300 ms of the last valid token. Standstill comes afterwards, and its time and distance are reported separately, both from the car's logs.
- **Lost tokens:** two lost tokens in a row do not stop the car; three in a row brake it to a standstill before it may move again.
- **Obstacles and the spot:** the car stops for anything in its path, and at the parking spot, whatever the tokens say.
- **Faults:** a delayed, flooded, crashed or hijacked gateway can only stop the car. A frozen or crashed supervisor makes the car brake by itself.

## How it works

Six programs; five run all the time, each at its own `SCHED_FIFO` priority:

| Process | Priority | User | Job |
|---|---|---|---|
| `htp-car` | 60 | root | The simulated car and its actuators (the stand-in for the hardware). It obeys only a root `htp-supervisor` and caps its own speed. It brakes by itself if commands stop for 60 ms or the supervisor's connection closes. |
| `htp-supervisor` | 50, grant thread 40 | root | The safety function. The car creeps only inside a grant. It commands the brake one control tick (20 ms) before a grant ends, for anything nearer than 300 mm, and at the parking spot. After any brake, the car must stand still before it moves again. |
| `htp-verifier` | 30 | root | Holds the pairing key. It issues nonces, checks tokens with HMAC-SHA256 (OpenSSL `libcrypto`) and turns valid ones into grants. |
| `htp-gateway` | 10 | uid 1001 | The network-facing app gateway (HTTP on port 4140). It serves the phone page and passes nonces and tokens. It has no key and runs in a read-only directory of its own. |
| `htp-keeper` | 10 | root | Starts the gateway under uid 1001 and restarts it whenever it dies. The QNX image used has no SLM, so the keeper does SLM's job. |
| `htp-attack` | - | uid 1001 | A test tool: what a hijacked gateway would try. |

**The rule.** A valid token grants motion until 300 ms after the car issued the nonce that token answers. The grant counts from the car's own clock, so a token that is delayed or held back buys less motion, never more.

The tokens the car refuses:
- forged (wrong MAC);
- replayed (the nonce was already used);
- out-of-order (the sequence number does not increase);
- stale (too old to grant anything);
- unknown nonce.

**Lost tokens, in numbers.** With a token every 80 ms, the token that follows two lost ones arrives about 240 ms after the last good one, before the grant runs out at 280 ms. With three lost, the next would arrive about 320 ms after the last good one, after the grant has run out, so the car brakes.

**The phone page** (`web/phone.html`, served by the gateway) signs in the browser with WebCrypto HMAC. The pairing key arrives in the URL fragment (`#k=...`), which the browser never sends to the gateway. Next to the button, a top-down view of the car is drawn from state the car, the supervisor and the verifier publish read-only.

## Why QNX

- **Separate processes on a microkernel** (all of `src/`). The network stack, the gateway, the verifier, the supervisor and the car are separate processes. Each fault in the tests below is contained in the process where it happens.
- **Message passing with priority inheritance** (`MsgSend`, `MsgReceive`, `name_attach`, `name_open`). The verifier and the supervisor's grant thread serve each request at the client's priority. A flood from the gateway therefore runs at priority 10, never at 30 or 40. `pidin` shows this mid-flood: the verifier thread at 10 instead of 30, the grant thread at 10 instead of 40, and the control thread still at 50.
- **A private channel for the control thread** (`ChannelCreate(_NTO_CHF_PRIVATE)` in `src/supervisor.c`, `main`). Only its own timer pulses and its own grant thread can reach it. It arms the grant-expiry timer itself (`timer_settime(..., TIMER_ABSTIME, ...)`) on every wake-up, so no other thread's delay can postpone a brake.
- **Timers that deliver pulses** (`timer_create`, `SIGEV_PULSE_INIT`): the 20 ms control tick, the absolute expiry timer and the car's 10 ms physics tick.
- **Disconnect pulses** (`_PULSE_CODE_DISCONNECT` in `src/car.c`). The car brakes the moment the supervisor's connection closes.
- **Client credentials** (`ConnectClientInfo`, plus `/proc/<pid>/exefile`). The car takes commands only from a root `htp-supervisor`, and the supervisor takes grants only from a root `htp-verifier`.
- **Published state in shared memory** (`shm_open`, `mmap` and a seqlock, in `src/htp.h`). Its owner writes it at mode 0644, and the gateway maps it read-only.
- **Logging that never blocks a time-critical thread.** Each producing thread has a preallocated ring that a priority-5 thread writes out. Lines lost to a full ring are counted (`LOGDROP`).

**Security policies.** The QNX image used here carries the `secpol` utility and `libsecpol`, but `procnto` runs without a loaded policy. Enabling one means rebuilding the image, so this build contains the gateway with its own user ID, root-only directories and the servers' credential checks instead.

## Proof from a run

`scripts/scenario.py` runs 13 steps against the target. `scripts/check_run.py` reads the target's own logs (all timed by its `CLOCK_MONOTONIC`) and checks each step. One run on QNX 8.0 x86_64 in QEMU (plain TCG emulation) gave **RESULT: PASS**.

The times below are our own software's, measured under emulation.

| Step | What was done | What the logs show |
|---|---|---|
| all | every let-go | 32 of 32 brakes commanded within 300 ms of the last valid token; smallest margin 17.4 ms. Standstill 0 to 184 ms after the brake command; 0 to 48 mm travelled while stopping (35 stops). |
| 2, 3 | two, then three lost tokens in a row | two lost: no brake; three lost: brake, then the let-go brake |
| 4 | a forged token inside the last grant window | rejected; the brake still answered the last valid token, 282.6 ms after its nonce |
| 5 | a box 0.9 m ahead while the button is held | braked for the box; no contact |
| 6 | the gateway holds tokens back 150 ms | tokens still valid; the let-go brake came 127 ms after the last token arrived, earlier, never later |
| 7 | the gateway holds tokens back 400 ms | 25 tokens stale, 0 granted, so the car could not move |
| 8 | eight clients flood the gateway with forged tokens | 1,397 forged tokens rejected and 0 granted (the verifier's running counter reached 1,398 with step 4's; 409 log lines were dropped by a full ring and counted); the let-go brake was on time |
| 9 | the gateway is killed mid-hold | the keeper restarted it; the brakes were on time |
| 10 | the supervisor is frozen (SIGSTOP) | the car braked by itself 82 ms after the last valid grant |
| 11 | the supervisor is killed | the car braked by itself 40 ms after the last valid grant; a new supervisor took over |
| 12 | `htp-attack` as the gateway's user | 0 of 6 attempts succeeded: read the key, command the car, hand the supervisor a grant, kill the supervisor, move the box, write the published state |
| 13 | hold until parked | parked at 5,002 mm, standing at 5,046 mm |
| all | unwanted motion | every CREEP the car received came within 300 ms of a valid grant |

## Build (QNX SDP 8.0.0, qcc 12.2.0)

Toolchain: QNX Software Development Platform 8.0.0, using `qcc` 12.2.0 with the `gcc_ntox86_64` variant. It links against the SDP's `libsocket` and OpenSSL `libcrypto`. In the SDP environment (`source qnxsdp-env.sh`, or `qnxsdp-env.bat` on Windows):

    make

This builds `out/htp-car`, `htp-supervisor`, `htp-verifier`, `htp-gateway`, `htp-keeper` and `htp-attack` for x86_64 QNX 8.0. The build output is not committed.

## Run on a QNX 8.0 target in QEMU

**The image.** The target is QNX 8.0.0 x86_64, made with the SDP's image tool:

    mkqnximage --type=qemu --arch=x86_64 --ram=512M --ssh-ident=<your public key> --sshd-pregen=no --clean --build

Its stock users include uid 1001, which the gateway runs as.

**Booting it.** We ran it in QEMU 11.1.0 (plain TCG emulation, 2 CPUs, 512 MB) with user networking. It forwards ssh (host 9140 to guest 22) and the gateway (host 4140 to guest 4140):

    qemu-system-x86_64 -accel tcg -cpu max -smp 2 -m 512 -display none -serial file:serial.log \
      -drive file=disk-qemu,format=raw,if=ide -netdev user,id=n0,hostfwd=tcp::9140-:22,hostfwd=tcp::4140-:4140 \
      -device virtio-net-pci,netdev=n0 -object rng-builtin,id=rng0 -device virtio-rng-pci,rng=rng0

**Running Hold to Park:**

    python scripts/keygen.py ../htp_key.hex           # the pairing key, outside the repository
    export HTP_SSH_PORT=9140 HTP_SSH_KEY=<ssh identity> HTP_KNOWN_HOSTS=<known_hosts file> HTP_KEYFILE=../htp_key.hex
    sh scripts/target.sh deploy                       # stops a running copy, copies programs, page and key
    sh scripts/target.sh start                        # prints the processes and their priorities
    python scripts/scenario.py --key ../htp_key.hex --out run1   # the 13 steps
    sh scripts/target.sh logs run1 && python scripts/check_run.py run1

The phone page: open `http://127.0.0.1:4140/#k=<the key in hex>` and hold the button. `node scripts/page_check.mjs ../htp_key.hex run1` does the same in headless Microsoft Edge (it needs `npm install playwright-core`).

For a live demonstration, `python scripts/bench.py` serves a small test bench on port 4141. Each request starts one fault or attack while you hold the button on the page:
- `/forge`: forged notes;
- `/flood`: eight fake phones;
- `/kill-gateway`;
- `/kill-supervisor` and `/restart-supervisor`;
- `/reset`: the car back to the start line.

The demo video was filmed this way.

## Layout

- `src/`: the six programs and `htp.h` (the rules, message formats, published state and logging).
- `web/phone.html`: the phone page.
- `target/`: `run.sh`, `stop.sh` and `restart-supervisor.sh`, run on the QNX target.
- `scripts/`:
  - `target.sh`: deploy and control over ssh;
  - `keygen.py`: make the pairing key;
  - `phone.py`: the phone as a script;
  - `scenario.py`: the 13 steps;
  - `check_run.py`: the log checker;
  - `page_check.mjs`: the browser check;
  - `bench.py`: the live test bench.

## Limits

- **Simulated car.** It is a simple, honest longitudinal model: 0.5 m/s creep, 0.5 m/s² to start, 3 m/s² to brake. There is no real car, sensor or phone.
- **Emulated timing.** All timings come from QEMU emulation and describe this software, not QNX.
- **Weak program-name check.** The sender check by program name (`/proc/<pid>/exefile`) only adds to the user-ID check; it would not stop an attacker who already has root.

## Licence

MIT, see `LICENSE`.
