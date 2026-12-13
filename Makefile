# Hold to Park: build for QNX 8.0 with the SDP 8.0 compiler (qcc).
# Run inside the SDP environment (source qnxsdp-env.sh, or qnxsdp-env.bat on Windows), then: make
CC      = qcc
VARIANT ?= gcc_ntox86_64
CFLAGS  = -V$(VARIANT) -O2 -Wall -Wextra -std=gnu11
OUT     = out
BINS    = $(OUT)/htp-car $(OUT)/htp-supervisor $(OUT)/htp-verifier $(OUT)/htp-gateway \
          $(OUT)/htp-keeper $(OUT)/htp-attack

all: $(BINS)

$(OUT)/htp-car: src/car.c src/htp.h | $(OUT)
	$(CC) $(CFLAGS) -o $@ src/car.c

$(OUT)/htp-supervisor: src/supervisor.c src/htp.h | $(OUT)
	$(CC) $(CFLAGS) -o $@ src/supervisor.c

$(OUT)/htp-verifier: src/verifier.c src/htp.h | $(OUT)
	$(CC) $(CFLAGS) -o $@ src/verifier.c -lcrypto

$(OUT)/htp-gateway: src/gateway.c src/htp.h | $(OUT)
	$(CC) $(CFLAGS) -o $@ src/gateway.c -lsocket

$(OUT)/htp-keeper: src/keeper.c src/htp.h | $(OUT)
	$(CC) $(CFLAGS) -o $@ src/keeper.c

$(OUT)/htp-attack: src/attack.c src/htp.h | $(OUT)
	$(CC) $(CFLAGS) -o $@ src/attack.c

$(OUT):
	mkdir -p $(OUT)

clean:
	rm -rf $(OUT)

.PHONY: all clean
