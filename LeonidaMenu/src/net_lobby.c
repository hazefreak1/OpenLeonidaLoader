#include "net_lobby.h"

#include "globals.h"

#define NET_LOBBY_BLOCK UINT64_C(0x9200003800)
#define NET_LOBBY_MAGIC UINT64_C(0x45424f52504f5544) /* "DUOB..." */
#define NET_LOBBY_PORT_HI 0x75u
#define NET_LOBBY_PORT_LO 0xe5u

typedef struct NetLobbyBlock {
	uint64_t magic;
	uintptr_t socket_fn;
	uintptr_t sendto_fn;
	uintptr_t recvfrom_fn;
} NetLobbyBlock;

static inline uint32_t u32at(const uint8_t* p)
{
	uint32_t v;
	__builtin_memcpy(&v, p, 4);
	return v;
}

static void copy_text(char* dst, unsigned size, const char* text)
{
	unsigned i = 0;
	while (i + 1 < size && text[i]) {
		dst[i] = text[i];
		++i;
	}
	dst[i] = 0;
}

static void status_text(void)
{
	char* p = g_lobbyStatus;
	if (!g_lobbyEnabled) {
		copy_text(p, sizeof(g_lobbyStatus), "Bridge disabled");
		return;
	}
	if (!g_lobbyLinked) {
		copy_text(p, sizeof(g_lobbyStatus), "Waiting for bridge");
		return;
	}
	const char prefix[] = "Lobby linked - ";
	unsigned i = 0;
	while (prefix[i]) p[i] = prefix[i], ++i;
	unsigned n = (unsigned)g_lobbyPlayers;
	char digits[10];
	unsigned d = 0;
	do {
		digits[d++] = (char)('0' + n % 10);
		n /= 10;
	} while (n);
	while (d && i + 1 < sizeof(g_lobbyStatus)) p[i++] = digits[--d];
	copy_text(p + i, sizeof(g_lobbyStatus) - i, " players");
}

void net_lobby_tick(uint32_t frame)
{
	static int32_t socket = -2;
	static uintptr_t socket_fn, sendto_fn, recvfrom_fn;
	static uint32_t hello_frame;

	NetLobbyBlock* block = (NetLobbyBlock*)(uintptr_t)NET_LOBBY_BLOCK;
	if (block->magic != NET_LOBBY_MAGIC) {
		g_lobbyLinked = 0;
		g_lobbyPlayers = 0;
		g_lobbyMyId = 0;
		status_text();
		return;
	}

	socket_fn = block->socket_fn;
	sendto_fn = block->sendto_fn;
	recvfrom_fn = block->recvfrom_fn;

	if (!g_lobbyEnabled) {
		socket = -1;
		g_lobbyLinked = 0;
		g_lobbyPlayers = 0;
		g_lobbyMyId = 0;
		status_text();
		return;
	}

	if (socket == -2) {
		socket = -1;
		if (!socket_fn || !sendto_fn || !recvfrom_fn) {
			status_text();
			return;
		}
		socket = ((int (*)(const char*, int, int, int))socket_fn)("sxb1_lobby", 2, 2, 0);
		if (socket < 0) {
			status_text();
			return;
		}
		hello_frame = 0;
	}

	uint8_t hello[9] = {'S', 'X', 'B', '1', 1, 0, 0, 0, 0};
	if (frame - hello_frame >= 30 || frame < hello_frame) {
		hello_frame = frame;
		__builtin_memcpy(hello + 5, &frame, 4);
		uint8_t to[16] = {16, 2, NET_LOBBY_PORT_HI, NET_LOBBY_PORT_LO, 127, 0, 0, 1};
		((int (*)(int, const void*, unsigned long, int, const void*, unsigned int))sendto_fn)(
		    socket, hello, sizeof(hello), 0, to, 16);
	}

	uint8_t packet[256];
	uint8_t from[16];
	for (int i = 0; i < 32; ++i) {
		unsigned int from_len = 16;
		int n = ((int (*)(int, void*, unsigned long, int, void*, unsigned int*))recvfrom_fn)(
		    socket, packet, sizeof(packet), 0x80, from, &from_len);
		if (n < 5) break;
		if (packet[0] != 'S' || packet[1] != 'X' || packet[2] != 'B' || packet[3] != '1') continue;
		if (packet[4] == 3 && n >= 17) {
			g_lobbyLinked = packet[5] ? 1 : 0;
			g_lobbyMyId = packet[5] ? (int32_t)u32at(packet + 6) : 0;
			uint16_t players;
			__builtin_memcpy(&players, packet + 14, 2);
			g_lobbyPlayers = (int32_t)players;
		}
	}

	status_text();
}
