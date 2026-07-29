/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * Deterministic RDP-UDP/RDPEMT wire-codec tests
 *
 * Licensed under the Apache License, Version 2.0
 */

#include <string.h>

#include <freerdp/client.h>
#include <freerdp/settings.h>
#include <freerdp/transport_io.h>

#include <winpr/assert.h>
#include <winpr/crt.h>
#include <winpr/stream.h>
#include <winpr/winsock.h>

#include "../rdpudp.h"

WINPR_STATIC_ASSERT(sizeof(rdpTransportLayer) == 64 * sizeof(UINT64));

static rdpContext* test_client_context_new(void)
{
	RDP_CLIENT_ENTRY_POINTS entry = WINPR_C_ARRAY_INIT;
	entry.Version = RDP_CLIENT_INTERFACE_VERSION;
	entry.Size = sizeof(RDP_CLIENT_ENTRY_POINTS_V1);
	entry.ContextSize = sizeof(rdpContext);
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
	     result.negotiatedVersion == 0x0101;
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

int TestRdpUdp(WINPR_ATTR_UNUSED int argc, WINPR_ATTR_UNUSED char* argv[])
{
	const BOOL ok = test_transport_socket_control() && test_sequence_wrap() &&
	                test_syn_and_syn_ack() && test_rdpemt_create_request();
	return ok ? 0 : -1;
}
