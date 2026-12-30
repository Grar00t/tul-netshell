CC ?= cc
CLANG ?= clang

CFLAGS := -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Isrc
SANFLAGS := -std=c99 -O1 -g -Wall -Wextra -Wpedantic -Werror -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Isrc \
	-fsanitize=address,undefined -fno-sanitize-recover=all

LDFLAGS := $(shell pkg-config --libs libcurl libssh2 2>/dev/null || echo "-lcurl -lssh2")
CURL_INC := $(shell pkg-config --cflags libcurl libssh2 2>/dev/null)

BUILD := build
BIN := $(BUILD)/tul-netshell

CORE_SRCS := \
	src/tui.c \
	src/term_raw.c \
	src/os_bridge.c \
	src/net_probe.c \
	src/cisco_restconf.c \
	src/cisco_ise.c \
	src/cisco_cli_ssh.c \
	src/cisco_fmc.c \
	src/cisco_support.c \
	src/cisco_cloud.c \
	src/netconf_ssh.c \
	src/tul_util.c \
	src/mcp_server.c

CORE_OBJS := $(patsubst src/%.c,$(BUILD)/%.o,$(CORE_SRCS))
MAIN_OBJ := $(BUILD)/main.o

TEST_SRCS := \
	tests/test_tui.c \
	tests/test_os_bridge.c \
	tests/test_net_probe.c \
	tests/test_tul_util.c \
	tests/test_cisco_ise.c \
	tests/test_cisco_cli_ssh.c \
	tests/test_cisco_fmc.c \
	tests/test_cisco_support.c \
	tests/test_cisco_cloud.c \
	tests/test_netconf_ssh.c \
	tests/test_mcp_server.c \
	tests/test_ipc_pipe.c

TEST_BINS := $(patsubst tests/%.c,$(BUILD)/%,$(TEST_SRCS))
IPC_BIN := $(BUILD)/g4-tul-ipc

.PHONY: all ipc xdp test san clean

all: $(BIN)

ipc: $(BIN) $(IPC_BIN)

$(IPC_BIN): examples/g4_tul_ipc.c | $(BUILD)
	$(CC) $(CFLAGS) $< -o $@

xdp: $(BUILD)/tul_xdp_drop.o

$(BUILD)/tul_xdp_drop.o: ebpf/tul_xdp_drop.c | $(BUILD)
	$(CLANG) -O2 -g -target bpf -Wall -Wextra -Werror -c $< -o $@

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CFLAGS) $(CURL_INC) -c $< -o $@

$(BIN): $(MAIN_OBJ) $(CORE_OBJS)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BUILD)/test_%: tests/test_%.c $(CORE_OBJS) | $(BUILD)
	$(CC) $(CFLAGS) $(CURL_INC) $< $(CORE_OBJS) -o $@ $(LDFLAGS)

test: $(BIN) $(IPC_BIN) $(TEST_BINS)
	@for t in $(TEST_BINS); do echo "RUN $$t"; "$$t"; done

san: $(BIN) $(IPC_BIN) | $(BUILD)
	@for s in $(TEST_SRCS); do \
		out=$(BUILD)/san_$$(basename $$s .c); \
		$(CC) $(SANFLAGS) $(CURL_INC) $$s $(CORE_SRCS) -o $$out $(LDFLAGS) && "$$out"; \
	done

clean:
	rm -rf $(BUILD)

