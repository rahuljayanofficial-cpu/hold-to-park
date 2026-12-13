# Hold to Park

Park a car from your phone: the car creeps only while your finger holds the button, and it stops when anything fails. This repository is the car side, and it runs on QNX 8.0.

## How it works

Four QNX processes, each at its own `SCHED_FIFO` priority:

| Process | Priority | Job |
|---|---|---|
| `htp-car` | 60 | The simulated car and its actuators. Obeys only the supervisor, caps its own speed, and brakes by itself if commands stop for 60 ms or the supervisor's connection closes. |
| `htp-supervisor` | 50 (grant thread 40) | The safety function. The car creeps only inside a grant. It brakes when the grant runs out, for anything nearer than 300 mm, and at the parking spot. |
| `htp-verifier` | 30 | Holds the pairing key. Issues nonces, checks tokens (HMAC-SHA256, OpenSSL `libcrypto`) and turns valid ones into grants. |
| `htp-gateway` | 10 | The network-facing app gateway (HTTP). It has no key and only passes nonces and tokens. |

**The rule.** While the button is held, the phone asks the car for a fresh nonce and answers it with a token signed with the pairing key, every 100 ms. A valid token grants motion until 300 ms after the car issued that nonce. Grants count from the car's own clock, so a delayed or withheld token buys less motion, never more. The supervisor sends the brake command 10 ms before a grant ends.

**Rejected tokens:**
- forged: the MAC is wrong;
- replay: the nonce was already used;
- out-of-order: the sequence number is not increasing;
- stale: the nonce is too old to grant anything;
- unknown-nonce: the car never issued that nonce, or no longer holds it.

**Lost tokens.** A grant that runs out always brakes the car. If a valid token arrives within 50 ms and the car is still rolling, it carries on. Otherwise the car comes to a stop before it may move again.

## QNX features it uses

- **Message passing between the four processes** (`name_attach`, `name_open`, `MsgSend`, `MsgReceive`): all of `src/`.
- **Priority inheritance on messages:** the verifier and the supervisor's grant thread do a client's work at the client's priority. A flood from the gateway therefore stays at priority 10.
- **A private channel (`_NTO_CHF_PRIVATE`) for the supervisor's control thread:** only its own timer pulses and its own grant thread reach it (`src/supervisor.c`, `main`).
- **Timers delivering pulses** (`timer_create`, `SIGEV_PULSE_INIT`, `TIMER_ABSTIME`): the 20 ms control tick, the absolute grant-expiry timer and the 10 ms physics tick.
- **Disconnect pulses (`_PULSE_CODE_DISCONNECT`):** the car brakes when the supervisor's connection goes away (`src/car.c`).
- **Sender identity** (`_msg_info.pid`, `/proc/<pid>/exefile`): the car takes commands only from the supervisor, and the supervisor takes grants only from the verifier.
- **Logging that never blocks a time-critical thread:** a preallocated ring per thread, written out by a priority-5 thread (`src/htp.h`).

## Build (QNX SDP 8.0, qcc 12.2.0)

In the SDP environment (`source qnxsdp-env.sh`, or `qnxsdp-env.bat` on Windows):

    make

This builds `out/htp-car`, `out/htp-supervisor`, `out/htp-verifier` and `out/htp-gateway` for x86_64, the QNX 8.0 target in QEMU.

## Run on a QNX 8.0 target in QEMU

The target is a QNX 8.0 x86_64 image made with `mkqnximage --type=qemu` and booted in QEMU with user networking. It forwards ssh (here, host 9140 to guest 22) and the gateway port (host 4140 to guest 4140).

    python scripts/keygen.py ../htp_key.hex          # the pairing key, outside the repository
    export HTP_SSH_PORT=9140 HTP_SSH_KEY=<ssh identity> HTP_KNOWN_HOSTS=<known_hosts file> HTP_KEYFILE=../htp_key.hex
    sh scripts/target.sh deploy
    sh scripts/target.sh start                       # prints the four processes and their priorities
    python scripts/phone.py --key ../htp_key.hex m1   # hold, release, lost tokens and attacks
    sh scripts/target.sh logs run1 && python scripts/check_run.py run1

`check_run.py` reads the target's own logs (`supervisor.log`, `verifier.log` and `car.log`, all timed by the target's monotonic clock) and prints what they prove.
