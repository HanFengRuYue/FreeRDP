/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * Deterministic RDP-UDP/RDPEMT wire-codec tests
 *
 * Licensed under the Apache License, Version 2.0
 */

#include <stdio.h>
#include <string.h>

#include <freerdp/client.h>
#include <freerdp/settings.h>
#include <freerdp/transport_io.h>

#include <winpr/assert.h>
#include <winpr/crt.h>
#include <winpr/stream.h>
#include <winpr/winsock.h>

#include "../rdpudp.h"
#include "../multitransport.h"

WINPR_STATIC_ASSERT(sizeof(rdpTransportLayer) == 64 * sizeof(UINT64));

static rdpContext* test_client_context_new(void)
{
	RDP_CLIENT_ENTRY_POINTS entry = WINPR_C_ARRAY_INIT;
	entry.Version = RDP_CLIENT_INTERFACE_VERSION;
	entry.Size = sizeof(RDP_CLIENT_ENTRY_POINTS_V1);
	entry.ContextSize = sizeof(rdpClientContext);
	return freerdp_client_context_new(&entry);
}

static BOOL test_get_socket_false(WINPR_ATTR_UNUSED void* userContext, SOCKET* socket)
{
	if (!socket)
		return FALSE;
	*socket = (SOCKET)42;
	return FALSE;
}

static BOOL test_get_socket_invalid(WINPR_ATTR_UNUSED void* userContext, SOCKET* socket)
{
	if (!socket)
		return FALSE;
	*socket = INVALID_SOCKET;
	return TRUE;
}

static BOOL test_unavailable_transport_socket(pTransportLayerGetSocket callback)
{
	BOOL ok = FALSE;
	rdpContext* context = test_client_context_new();
	if (!context)
		return FALSE;

	rdpTransport* transport = freerdp_get_transport(context);
	const rdpTransportIo* io = freerdp_get_io_callbacks(context);
	if (!transport || !io || !io->AttachLayer)
		goto cleanup;

	rdpTransportLayer* layer = transport_layer_new(transport, 0);
	if (!layer)
		goto cleanup;
	layer->GetSocket = callback;
	if (!io->AttachLayer(transport, layer))
	{
		transport_layer_free(layer);
		goto cleanup;
	}

	int lastSocketError = 0;
	UINT32 failureStage = RDPUDP_CLIENT_FAILURE_NONE;
	const SOCKET socket =
	    rdpudp_test_connect_socket(context->rdp, &lastSocketError, &failureStage);
	ok = socket == INVALID_SOCKET && lastSocketError == WSAENOTSOCK &&
	     failureStage == RDPUDP_CLIENT_FAILURE_SOCKET_CONNECT;

cleanup:
	freerdp_client_context_free(context);
	return ok;
}

static BOOL test_route_gate(void)
{
	BOOL ok = FALSE;
	rdpContext* context = test_client_context_new();
	if (!context)
		return FALSE;

	const UINT32 rejected[] = { PROXY_TYPE_HTTP, PROXY_TYPE_SOCKS, 3 };
	for (size_t x = 0; x < ARRAYSIZE(rejected); x++)
	{
		if (!freerdp_settings_set_uint32(context->settings, FreeRDP_ProxyType, rejected[x]))
			goto cleanup;
		int lastSocketError = 0;
		UINT32 failureStage = RDPUDP_CLIENT_FAILURE_NONE;
		const SOCKET socket =
		    rdpudp_test_connect_socket(context->rdp, &lastSocketError, &failureStage);
		if (socket != INVALID_SOCKET || lastSocketError != WSAEOPNOTSUPP ||
		    failureStage != RDPUDP_CLIENT_FAILURE_UNSUPPORTED_ROUTE)
			goto cleanup;
	}

	const UINT32 direct[] = { PROXY_TYPE_NONE, PROXY_TYPE_IGNORE };
	for (size_t x = 0; x < ARRAYSIZE(direct); x++)
	{
		if (!freerdp_settings_set_uint32(context->settings, FreeRDP_ProxyType, direct[x]))
			goto cleanup;
		int lastSocketError = 0;
		UINT32 failureStage = RDPUDP_CLIENT_FAILURE_NONE;
		const SOCKET socket =
		    rdpudp_test_connect_socket(context->rdp, &lastSocketError, &failureStage);
		if (socket != INVALID_SOCKET || lastSocketError != WSAENOTSOCK ||
		    failureStage != RDPUDP_CLIENT_FAILURE_SOCKET_CONNECT)
			goto cleanup;
	}

	/* Gateway bypass can leave this setting enabled after the actual route became direct. */
	if (!freerdp_settings_set_uint32(context->settings, FreeRDP_ProxyType, PROXY_TYPE_NONE) ||
	    !freerdp_settings_set_bool(context->settings, FreeRDP_GatewayEnabled, TRUE))
		goto cleanup;
	int lastSocketError = 0;
	UINT32 failureStage = RDPUDP_CLIENT_FAILURE_NONE;
	const SOCKET socket =
	    rdpudp_test_connect_socket(context->rdp, &lastSocketError, &failureStage);
	ok = socket == INVALID_SOCKET && lastSocketError == WSAENOTSOCK &&
	     failureStage == RDPUDP_CLIENT_FAILURE_SOCKET_CONNECT;

cleanup:
	freerdp_client_context_free(context);
	return ok;
}

static UINT16 test_sockaddr_port(const struct sockaddr_storage* address)
{
	if (address->ss_family == AF_INET)
		return _ntohs(((const struct sockaddr_in*)address)->sin_port);
	if (address->ss_family == AF_INET6)
		return _ntohs(((const struct sockaddr_in6*)address)->sin6_port);
	return 0;
}

static BOOL test_sockaddr_equal(const struct sockaddr_storage* left,
                                const struct sockaddr_storage* right)
{
	if (left->ss_family != right->ss_family || test_sockaddr_port(left) != test_sockaddr_port(right))
		return FALSE;
	if (left->ss_family == AF_INET)
	{
		const struct sockaddr_in* a = (const struct sockaddr_in*)left;
		const struct sockaddr_in* b = (const struct sockaddr_in*)right;
		return a->sin_addr.s_addr == b->sin_addr.s_addr;
	}
	if (left->ss_family == AF_INET6)
	{
		const struct sockaddr_in6* a = (const struct sockaddr_in6*)left;
		const struct sockaddr_in6* b = (const struct sockaddr_in6*)right;
		return memcmp(&a->sin6_addr, &b->sin6_addr, sizeof(a->sin6_addr)) == 0;
	}
	return FALSE;
}

static BOOL test_loopback_transport_socket(int family, const char* hostname, BOOL required)
{
	BOOL ok = FALSE;
	BOOL wsaStarted = FALSE;
	SOCKET listener = INVALID_SOCKET;
	SOCKET accepted = INVALID_SOCKET;
	SOCKET udp = INVALID_SOCKET;
	rdpContext* context = nullptr;
	rdpTransportLayer* layer = nullptr;
	WSADATA wsa = WINPR_C_ARRAY_INIT;

	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
		return FALSE;
	wsaStarted = TRUE;

	struct sockaddr_storage listenerAddress = WINPR_C_ARRAY_INIT;
	int listenerLength = 0;
	if (family == AF_INET)
	{
		struct sockaddr_in* address = (struct sockaddr_in*)&listenerAddress;
		address->sin_family = AF_INET;
		address->sin_addr.s_addr = _htonl(INADDR_LOOPBACK);
		address->sin_port = 0;
		listenerLength = sizeof(*address);
	}
#if !defined(_WIN32)
	else if (family == AF_INET6)
	{
		struct sockaddr_in6* address = (struct sockaddr_in6*)&listenerAddress;
		address->sin6_family = AF_INET6;
		address->sin6_addr = in6addr_loopback;
		address->sin6_port = 0;
		listenerLength = sizeof(*address);
	}
#endif
	else
		goto cleanup;

	listener = _socket(family, SOCK_STREAM, IPPROTO_TCP);
	if (listener == INVALID_SOCKET)
	{
		ok = !required;
		goto cleanup;
	}
	if (_bind(listener, (const struct sockaddr*)&listenerAddress, listenerLength) != 0 ||
	    _listen(listener, 1) != 0)
	{
		ok = !required;
		goto cleanup;
	}
	if (_getsockname(listener, (struct sockaddr*)&listenerAddress, &listenerLength) != 0)
		goto cleanup;

	context = test_client_context_new();
	if (!context)
		goto cleanup;
	rdpTransport* transport = freerdp_get_transport(context);
	const rdpTransportIo* io = freerdp_get_io_callbacks(context);
	if (!transport || !io || !io->ConnectLayer || !io->AttachLayer)
		goto cleanup;

	layer = io->ConnectLayer(transport, hostname, test_sockaddr_port(&listenerAddress), 2000);
	if (!layer || !io->AttachLayer(transport, layer))
		goto cleanup;
	layer = nullptr; /* The transport BIO owns the layer after AttachLayer succeeds. */

	struct sockaddr_storage acceptedAddress = WINPR_C_ARRAY_INIT;
	int acceptedLength = sizeof(acceptedAddress);
	accepted = _accept(listener, (struct sockaddr*)&acceptedAddress, &acceptedLength);
	if (accepted == INVALID_SOCKET)
		goto cleanup;

	int lastSocketError = -1;
	UINT32 failureStage = RDPUDP_CLIENT_FAILURE_SOCKET_CONNECT;
	udp = rdpudp_test_connect_socket(context->rdp, &lastSocketError, &failureStage);
	if (udp == INVALID_SOCKET || lastSocketError != 0 ||
	    failureStage != RDPUDP_CLIENT_FAILURE_NONE)
		goto cleanup;

	struct sockaddr_storage udpPeer = WINPR_C_ARRAY_INIT;
	int udpPeerLength = sizeof(udpPeer);
	if (_getpeername(udp, (struct sockaddr*)&udpPeer, &udpPeerLength) != 0 ||
	    !test_sockaddr_equal(&listenerAddress, &udpPeer))
		goto cleanup;

	int socketType = 0;
	int socketTypeLength = sizeof(socketType);
	if (_getsockopt(udp, SOL_SOCKET, SO_TYPE, (char*)&socketType, &socketTypeLength) != 0 ||
	    socketType != SOCK_DGRAM)
		goto cleanup;
	ok = TRUE;

cleanup:
	if (udp != INVALID_SOCKET)
		closesocket(udp);
	if (accepted != INVALID_SOCKET)
		closesocket(accepted);
	if (layer)
		transport_layer_free(layer);
	freerdp_client_context_free(context);
	if (listener != INVALID_SOCKET)
		closesocket(listener);
	if (wsaStarted)
		WSACleanup();
	return ok;
}

typedef struct
{
	SOCKET socket;
} TestSocketLayerContext;

static BOOL test_socket_layer_get_socket(void* userContext, SOCKET* socket)
{
	if (!userContext || !socket)
		return FALSE;
	const TestSocketLayerContext* context = (const TestSocketLayerContext*)userContext;
	*socket = context->socket;
	return context->socket != INVALID_SOCKET;
}

static BOOL test_socket_layer_close(void* userContext)
{
	if (!userContext)
		return FALSE;
	TestSocketLayerContext* context = (TestSocketLayerContext*)userContext;
	if (context->socket != INVALID_SOCKET)
	{
		closesocket(context->socket);
		context->socket = INVALID_SOCKET;
	}
	return TRUE;
}

static BOOL test_unconnected_transport_socket(void)
{
	BOOL ok = FALSE;
	WSADATA wsa = WINPR_C_ARRAY_INIT;
	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
		return FALSE;

	rdpContext* context = test_client_context_new();
	if (!context)
		goto cleanup;
	rdpTransport* transport = freerdp_get_transport(context);
	const rdpTransportIo* io = freerdp_get_io_callbacks(context);
	if (!transport || !io || !io->AttachLayer)
		goto cleanup;

	rdpTransportLayer* layer = transport_layer_new(transport, sizeof(TestSocketLayerContext));
	if (!layer)
		goto cleanup;
	TestSocketLayerContext* layerContext = (TestSocketLayerContext*)layer->userContext;
	layerContext->socket = _socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	layer->GetSocket = test_socket_layer_get_socket;
	layer->Close = test_socket_layer_close;
	if (layerContext->socket == INVALID_SOCKET || !io->AttachLayer(transport, layer))
	{
		transport_layer_free(layer);
		goto cleanup;
	}

	int lastSocketError = 0;
	UINT32 failureStage = RDPUDP_CLIENT_FAILURE_NONE;
	const SOCKET socket =
	    rdpudp_test_connect_socket(context->rdp, &lastSocketError, &failureStage);
	ok = socket == INVALID_SOCKET && lastSocketError != 0 &&
	     failureStage == RDPUDP_CLIENT_FAILURE_SOCKET_CONNECT;

cleanup:
	freerdp_client_context_free(context);
	WSACleanup();
	return ok;
}

static BOOL test_transport_socket_control(void)
{
	const BOOL callbacks = test_unavailable_transport_socket(nullptr) &&
	                       test_unavailable_transport_socket(test_get_socket_false) &&
	                       test_unavailable_transport_socket(test_get_socket_invalid);
	const BOOL loopback4 = test_loopback_transport_socket(AF_INET, "127.0.0.1", TRUE);
#if !defined(_WIN32)
	const BOOL loopback6 = test_loopback_transport_socket(AF_INET6, "::1", FALSE);
#else
	const BOOL loopback6 = TRUE;
#endif
	return callbacks && test_route_gate() && test_unconnected_transport_socket() && loopback4 &&
	       loopback6;
}

static BOOL test_sequence_wrap(void)
{
	return (rdpudp_test_sequence16_distance(0xFFFEu, 1u) == 3u) &&
	       (rdpudp_test_sequence32_distance(0xFFFFFFFEu, 1u) == 3u);
}

static BOOL test_syn_and_syn_ack(void)
{
	BYTE cookie[RDPUDP_COOKIE_LEN] = { 0 };
	for (size_t x = 0; x < ARRAYSIZE(cookie); x++)
		cookie[x] = (BYTE)x;
	wStream* syn = Stream_New(nullptr, 1232);
	if (!syn)
		return FALSE;
	UINT32 sequence = 0;
	BOOL ok = rdpudp_test_write_syn(syn, INITIATE_REQUEST_PROTOCOL_UDPFECR, cookie, &sequence) &&
	          Stream_GetPosition(syn) == 1232;
	Stream_Free(syn, TRUE);
	if (!ok)
		return FALSE;

	BYTE ack[20] = { 0 };
	wStream sbuffer = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sbuffer, ack, sizeof(ack));
	Stream_Write_UINT32_BE(s, sequence);
	Stream_Write_UINT16_BE(s, 1024);
	Stream_Write_UINT16_BE(s, 0x1005); /* SYN | ACK | SYNEX */
	Stream_Write_UINT32_BE(s, 0xAABBCCDDu);
	Stream_Write_UINT16_BE(s, 1232);
	Stream_Write_UINT16_BE(s, 1132);
	Stream_Write_UINT16_BE(s, 1);      /* VERSION_INFO_VALID */
	Stream_Write_UINT16_BE(s, 0x0101); /* UDP2 v3 */

	rdpUdpClientBootstrapResult result = WINPR_C_ARRAY_INIT;
	ok = rdpudp_test_parse_syn_ack(ack, sizeof(ack), sequence, &result) &&
	     result.synAckReceived && result.serverInitialSequence == 0xAABBCCDDu &&
	     result.negotiatedVersion == 0x0101 && result.upstreamMtu == 1232;
	if (rdpudp_test_parse_syn_ack(ack, sizeof(ack) - 5, sequence, &result))
		ok = FALSE;
	ack[13] = 0; /* invalid upstream MTU */
	if (rdpudp_test_parse_syn_ack(ack, sizeof(ack), sequence, &result))
		ok = FALSE;
	return ok;
}

static BOOL test_rdpemt_create_request(void)
{
	BYTE cookie[RDPUDP_COOKIE_LEN] = { 0 };
	for (size_t x = 0; x < ARRAYSIZE(cookie); x++)
		cookie[x] = (BYTE)(0xF0u + x);
	BYTE buffer[28] = { 0 };
	wStream sbuffer = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sbuffer, buffer, sizeof(buffer));
	if (!rdpudp_test_write_create_request(s, 0x11223344u, cookie) ||
	    Stream_GetPosition(s) != sizeof(buffer))
		return FALSE;
	const BYTE prefix[] = { 0x00, 0x18, 0x00, 0x04, 0x44, 0x33, 0x22, 0x11,
	                        0x00, 0x00, 0x00, 0x00 };
	return memcmp(buffer, prefix, sizeof(prefix)) == 0 &&
	       memcmp(buffer + sizeof(prefix), cookie, sizeof(cookie)) == 0;
}

static BOOL test_v3_prefix_byte(void)
{
	/* Standard DATA packet with shortLength = 7 -> 0xE0 (MS-RDPEUDP2 2.2.1). */
	const UINT8 stdPrefix = rdpudp_test_v3_encode_prefix(0, 7);
	if (stdPrefix != 0xE0u)
		return FALSE;
	UINT8 type = 0xFF;
	UINT8 shortLen = 0xFF;
	if (!rdpudp_test_v3_decode_prefix(stdPrefix, &type, &shortLen) || type != 0 || shortLen != 7)
		return FALSE;

	/* Dummy packet (type=8) with shortLength = 5 -> (5<<5) | (8<<1) = 0xB0. */
	const UINT8 dummyPrefix = rdpudp_test_v3_encode_prefix(8, 5);
	if (dummyPrefix != 0xB0u)
		return FALSE;
	if (!rdpudp_test_v3_decode_prefix(dummyPrefix, &type, &shortLen) || type != 8 || shortLen != 5)
		return FALSE;

	/* Reserved bit 0 set must be rejected. */
	if (rdpudp_test_v3_decode_prefix(0xE1u, &type, &shortLen) ||
	    rdpudp_test_v3_decode_prefix(0x01u, &type, &shortLen))
		return FALSE;
	return TRUE;
}

static BOOL test_v1_ack_vector_rle(void)
{
	BYTE out[64] = { 0 };
	size_t outLen = 0;

	/* Before first data packet: empty ACK vector (uAckVectorSize = 0, 2 pad bytes). */
	if (!rdpudp_test_v1_encode_ack_vector(FALSE, 100, 99, 99, nullptr, 0, 32, out, sizeof(out),
	                                      &outLen) ||
	    outLen != 4 || out[0] != 0 || out[1] != 0 || out[2] != 0 || out[3] != 0)
		return FALSE;

	/* Single received packet (seq 100): run=1 encodes as 0 (state=0 -> 0x00), NOT 0x01. */
	if (!rdpudp_test_v1_encode_ack_vector(TRUE, 100, 100, 100, nullptr, 0, 32, out, sizeof(out),
	                                      &outLen) ||
	    outLen != 4 || out[0] != 0 || out[1] != 1 || out[2] != 0x00 || out[3] != 0)
		return FALSE;

	/* Run of 64 consecutive received packets (100..163): single byte 0x3F (64 - 1 = 63). */
	if (!rdpudp_test_v1_encode_ack_vector(TRUE, 100, 163, 163, nullptr, 0, 32, out, sizeof(out),
	                                      &outLen) ||
	    outLen != 4 || out[0] != 0 || out[1] != 1 || out[2] != 0x3Fu || out[3] != 0)
		return FALSE;

	/* Run of 65 consecutive received packets (100..164): two bytes {0x3F, 0x00}. */
	if (!rdpudp_test_v1_encode_ack_vector(TRUE, 100, 164, 164, nullptr, 0, 32, out, sizeof(out),
	                                      &outLen) ||
	    outLen != 4 || out[0] != 0 || out[1] != 2 || out[2] != 0x3Fu || out[3] != 0x00)
		return FALSE;

	/* Decode round-trip: {0x00 (1 RECV), 0xC1 (2 MISS), 0x02 (3 RECV)} ending at seq 105:
	 * covers 100(RECV), 101(MISS), 102(MISS), 103(RECV), 104(RECV), 105(RECV). */
	const BYTE vec[3] = { 0x00u, 0xC1u, 0x02u };
	const UINT32 pending[6] = { 100, 101, 102, 103, 104, 105 };
	BOOL acked[6] = { 0 };
	if (!rdpudp_test_v1_decode_ack_vector(105, vec, sizeof(vec), pending, ARRAYSIZE(pending),
	                                      acked))
		return FALSE;
	return acked[0] && !acked[1] && !acked[2] && acked[3] && acked[4] && acked[5];
}

static BOOL test_v1_send_segment_large_ack_vector(void)
{
	/* Previously overflowed 1232-byte wStream when vectorSize >= 15 and payloadLen == 1200. */
	size_t wireLen = 0;
	if (!rdpudp_test_v1_send_segment_large_ack_vector(1232, 100, 1184, &wireLen) || wireLen > 1232)
		return FALSE;
	if (!rdpudp_test_v1_send_segment_large_ack_vector(1132, 100, 1084, &wireLen) || wireLen > 1132)
		return FALSE;
	/* Oversized payload must STILL grow wStream safely without heap buffer overflow under ASan. */
	if (!rdpudp_test_v1_send_segment_large_ack_vector(1232, 100, 1200, &wireLen) || wireLen < 1208)
		return FALSE;
	return TRUE;
}

static BOOL test_v1_lossy_skip_and_mtu(void)
{
	UINT32 recvSeq = 0;
	UINT32 recvReadSeq = 0;
	UINT64 dropped = 0;
	/* initialSeq=100, packets 101..102 dropped, packet 103 arrived. */
	if (!rdpudp_test_v1_lossy_skip_missing(100, 103, &recvSeq, &recvReadSeq, &dropped))
		return FALSE;
	/* Both recvSequence and recvReadSequence must advance past skipped range 101..102 to 103! */
	if (recvSeq != 103 || recvReadSeq != 103 || dropped != 2)
		return FALSE;

	const size_t maxDvc1232 = rdpudp_test_lossy_max_dvc_pdu_size(1232);
	const size_t maxDvc1132 = rdpudp_test_lossy_max_dvc_pdu_size(1132);
	return maxDvc1232 >= 256 && maxDvc1232 <= 1120 && maxDvc1132 >= 256 && maxDvc1132 <= 1020 &&
	       maxDvc1132 < maxDvc1232;
}

static BOOL test_rdpemt_wire_frames(void)
{
	size_t queuedFrames = 99;
	size_t queuedBytes = 99;
	size_t autoDetectCount = 99;

	/* Zero-length RDPEMT DATA frame carrying an Auto-Detect subheader: must NOT enqueue 0-byte DVC. */
	if (!rdpudp_test_rdpemt_wire_frames(0, TRUE, &queuedFrames, &queuedBytes, &autoDetectCount) ||
	    queuedFrames != 0 || queuedBytes != 0 || autoDetectCount != 1)
		return FALSE;

	/* Max-size RDPEMT DATA frame (>61,699 B: 65,535 B payload + 8 B header = 65,543 B). */
	if (!rdpudp_test_rdpemt_wire_frames(UINT16_MAX, TRUE, &queuedFrames, &queuedBytes,
	                                    &autoDetectCount) ||
	    queuedFrames != 1 || queuedBytes != UINT16_MAX || autoDetectCount != 1)
		return FALSE;

	return TRUE;
}

int TestRdpUdp(WINPR_ATTR_UNUSED int argc, WINPR_ATTR_UNUSED char* argv[])
{
	struct
	{
		const char* name;
		BOOL (*fn)(void);
	} cases[] = {
		{ "transport_socket_control", test_transport_socket_control },
		{ "sequence_wrap", test_sequence_wrap },
		{ "syn_and_syn_ack", test_syn_and_syn_ack },
		{ "rdpemt_create_request", test_rdpemt_create_request },
		{ "v3_prefix_byte", test_v3_prefix_byte },
		{ "v3_sequence_and_wire", rdpudp_test_v3_sequence_and_wire },
		{ "v1_ack_vector_rle", test_v1_ack_vector_rle },
		{ "v1_send_segment_large_ack_vector", test_v1_send_segment_large_ack_vector },
		{ "v1_lossy_skip_and_mtu", test_v1_lossy_skip_and_mtu },
		{ "v1_recv_edge_cases", rdpudp_test_v1_recv_edge_cases },
		{ "dtls_bio_timers", rdpudp_test_dtls_bio_timers },
		{ "rdpemt_wire_frames", test_rdpemt_wire_frames },
		{ "rdpemt_pop_stream_and_bounds", rdpudp_test_pop_stream_and_bounds },
		{ "adaptive_poll_pacing", rdpudp_test_adaptive_poll_pacing },
		{ "ack_coalescing", rdpudp_test_ack_coalescing },
		{ "multitransport_soft_sync_and_state", multitransport_test_soft_sync_and_state },
		{ "multitransport_adaptive_timer_and_delivery",
		  multitransport_test_adaptive_timer_and_delivery }
	};

	for (size_t i = 0; i < ARRAYSIZE(cases); i++)
	{
		if (!cases[i].fn())
		{
			(void)fprintf(stderr, "TestRdpUdp failed: %s\n", cases[i].name);
			return -1;
		}
		(void)fprintf(stdout, "TestRdpUdp passed: %s\n", cases[i].name);
	}
	return 0;
}
