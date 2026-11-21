/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * RDP-UDP client bootstrap
 *
 * Licensed under the Apache License, Version 2.0
 */

#include <freerdp/config.h>

#include "rdpudp.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include <freerdp/log.h>

#include <openssl/bio.h>

#include <winpr/assert.h>
#include <winpr/cast.h>
#include <winpr/crt.h>
#include <winpr/custom-crypto.h>
#include <winpr/sysinfo.h>
#include <winpr/synch.h>
#include <winpr/stream.h>
#include <winpr/winsock.h>

#include "settings.h"
#include "rdp.h"
#include "../crypto/tls.h"

#if !defined(_WIN32)
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#else
#include <ws2tcpip.h>
#endif

#define TAG FREERDP_TAG("core.rdpudp")

enum
{
	RDPUDP_FLAG_SYN = 0x0001,
	RDPUDP_FLAG_ACK = 0x0004,
	RDPUDP_FLAG_DATA = 0x0008,
	RDPUDP_FLAG_FEC = 0x0010,
	RDPUDP_FLAG_ACK_OF_ACKS = 0x0100,
	RDPUDP_FLAG_SYNLOSSY = 0x0200,
	RDPUDP_FLAG_CORRELATION_ID = 0x0800,
	RDPUDP_FLAG_SYNEX = 0x1000,

	RDPUDP_VERSION_INFO_VALID = 0x0001,
	RDPUDP_PROTOCOL_VERSION_1 = 0x0001,
	RDPUDP_PROTOCOL_VERSION_2 = 0x0002,
	RDPUDP_PROTOCOL_VERSION_3 = 0x0101,

	RDPUDP_DEFAULT_MTU = 1232,
	RDPUDP_MIN_MTU = 1132,
	RDPUDP1_DATA_ACK_ROOM = 32,
	RDPUDP1_MAX_WIRE_OVERHEAD = 8 + RDPUDP1_DATA_ACK_ROOM + 8,
	RDPUDP2_MAX_WIRE_OVERHEAD = 32,
	RDPUDP_DTLS_RECORD_OVERHEAD = 64,
	RDPUDP_RECEIVE_WINDOW = 1024,
	RDPUDP_SYN_TIMEOUT_MS = 800,
	/* Windows retransmits SYN three times after the first send. */
	RDPUDP_SYN_SEND_ATTEMPTS = 4,
	RDPUDP_RECV_BUFFER_SIZE = 2048,
	RDPUDP1_RETRANSMIT_TIMEOUT_V1_MS = 500,
	RDPUDP1_RETRANSMIT_TIMEOUT_V2_MS = 300,
	RDPUDP1_MAX_RETRANSMITS = 5,
	RDPUDP1_KEEPALIVE_INTERVAL_MS = 8000,
	RDPUDP1_LOSSY_OUT_OF_ORDER_TIMEOUT_MS = 200,

	RDPUDP2_INITIAL_SEQUENCE = 100,
	RDPUDP2_PACKET_TYPE_DATA = 0,
	RDPUDP2_PACKET_TYPE_DUMMY = 8,
	RDPUDP2_FLAG_ACK = 0x0001,
	RDPUDP2_FLAG_DATA = 0x0004,
	RDPUDP2_FLAG_ACKVEC = 0x0008,
	RDPUDP2_FLAG_AOA = 0x0010,
	RDPUDP2_FLAG_OVERHEAD = 0x0040,
	RDPUDP2_FLAG_DELAYACKINFO = 0x0100,
	RDPUDP2_FLAG_NOACK = 0x0200,
	RDPUDP2_LOG_WINDOW = 10,
	RDPUDP2_DEFAULT_MAX_DELAYED_ACKS = 8,
	RDPUDP2_DEFAULT_DELAY_ACK_TIMEOUT_MS = 50,
	RDPUDP2_SEND_WINDOW = 256,
	RDPUDP2_RECV_WINDOW = 256,
	RDPUDP2_RETRANSMIT_TIMEOUT_MS = 250,
	RDPUDP2_MAX_RETRANSMITS = 8,
	RDPUDP2_KEEPALIVE_INTERVAL_MS = 8000,
	RDPUDP_IDLE_TIMEOUT_MS = 30000,
	RDPUDP_ASYNC_HANDSHAKE_TIMEOUT_MS = 15000,
	RDPUDP_MAX_RDPEMT_FRAME = UINT16_MAX + 260,
	RDPUDP_MAX_QUEUED_BYTES = 1024 * 1024,
	RDPUDP_MAX_QUEUED_FRAMES = 128,
	RDPUDP_MAX_AUTODETECT_FRAMES = 16,
	RDPUDP_MAX_AUTODETECT_BYTES = 4096,
	RDPUDP_MAX_EINTR_RETRIES = 8,
	RDPUDP_MAX_COALESCED_ACKS = 4,
	RDPUDP_POLL_FAST_MS = 25,

	RDPTUNNEL_HEADER_LENGTH = 4,
	RDPTUNNEL_CREATE_REQUEST_PAYLOAD_LENGTH = 24,
	RDPTUNNEL_CREATE_RESPONSE_PAYLOAD_LENGTH = 4,
	RDPTUNNEL_ACTION_CREATEREQUEST = 0x00,
	RDPTUNNEL_ACTION_CREATERESPONSE = 0x01,
	RDPTUNNEL_ACTION_DATA = 0x02,
	RDPTUNNEL_SUBHEADER_AUTODETECT_REQUEST = 0x00
};

typedef struct
{
	BOOL inUse;
	UINT32 dataSequence;
	UINT16 channelSequence;
	BYTE* payload;
	size_t payloadLength;
	UINT64 lastSentMs;
	UINT32 retransmits;
} rdpUdpPendingPacket;

typedef struct
{
	BOOL inUse;
	UINT16 dataSequence;
} rdpUdpRecvAckEntry;

typedef struct
{
	BOOL inUse;
	UINT32 channelSequence;
	BYTE* payload;
	size_t payloadLength;
} rdpUdpRecvSegment;

typedef struct
{
	rdpRdp* rdp;
	SOCKET sock;
	UINT16 requestedProtocol;
	UINT16 negotiatedVersion;
	UINT16 wireMtu;
	BOOL lossy;
	BOOL sentDelayAckInfo;
	BOOL receivedData;
	BOOL recvSequenceInitialized;
	BOOL aoaAnnounced;
	UINT16 announcedAoA;
	UINT32 sendSequence;
	UINT32 codedSequence;
	UINT32 recvSequence;
	UINT32 recvReadSequence;
	UINT32 recvAckHigh;
	UINT32 ackVectorStart;
	UINT16 channelSequence;
	UINT16 recvChannelSequence;
	int readTimeoutMs;
	rdpUdpPendingPacket pending[RDPUDP2_SEND_WINDOW];
	rdpUdpRecvAckEntry recvAcks[RDPUDP2_RECV_WINDOW];
	rdpUdpRecvSegment recvSegments[RDPUDP2_RECV_WINDOW];
	BYTE* readPayload;
	size_t readPayloadLength;
	size_t readPayloadOffset;
	UINT64 lastSendMs;
	UINT64 lastReceiveMs;
	UINT64 lastKeepaliveMs;
	UINT64 lossyOutOfOrderSinceMs;
	long mtu;
	INT64 dtlsRecvTimeoutMs;
	UINT64 dtlsTimeoutDeadlineMs;
	BOOL dtlsTimerExpired;
	BOOL deferAck;
	BOOL ackPending;
	UINT32 unackedPackets;
	rdpUdpClientBootstrapResult* result;
} rdpUdpConnection;

typedef struct rdp_udp_frame
{
	struct rdp_udp_frame* next;
	size_t length;
	BYTE data[];
} rdpUdpFrame;

struct rdp_udp_tunnel
{
	rdpUdpConnection* connection;
	rdpTls* tls;
	UINT16 requestedProtocol;
	rdpUdpClientBootstrapResult result;
	CRITICAL_SECTION lock;
	BOOL lockInitialized;
	BOOL aborted;
	rdpUdpTunnelState state;
	UINT32 requestId;
	BYTE cookie[RDPUDP_COOKIE_LEN];
	BYTE synPacket[RDPUDP_DEFAULT_MTU];
	size_t synPacketLength;
	UINT32 synAttempts;
	UINT64 stateStartedMs;
	UINT64 lastSynMs;
	HANDLE socketEvent;
	BIO* pendingBio;
	BYTE* wireBuffer;
	size_t wireLength;
	size_t wireCapacity;
	wStream* rxQueue[RDPUDP_MAX_QUEUED_FRAMES];
	size_t rxQueueHead;
	size_t rxQueuedBytes;
	size_t rxQueuedFrames;
	rdpUdpFrame* autoDetectHead;
	rdpUdpFrame* autoDetectTail;
	size_t autoDetectQueuedBytes;
	size_t autoDetectQueuedFrames;
};

static int rdpudp_socket_error(void)
{
#if defined(_WIN32)
	return WSAGetLastError();
#else
	return errno;
#endif
}

static int rdpudp_send_retry(SOCKET sock, const BYTE* data, size_t length)
{
	const int ilength = WINPR_ASSERTING_INT_CAST(int, length);
	int rc = -1;
	for (unsigned attempt = 0; attempt <= RDPUDP_MAX_EINTR_RETRIES; attempt++)
	{
		rc = _send(sock, (const char*)data, ilength, 0);
		if (rc >= 0)
			return rc;
		if (WSAGetLastError() != WSAEINTR)
			return rc;
	}
	return rc;
}

static int rdpudp_recv_retry(SOCKET sock, BYTE* data, size_t length)
{
	const int ilength = WINPR_ASSERTING_INT_CAST(int, length);
	int rc = -1;
	for (unsigned attempt = 0; attempt <= RDPUDP_MAX_EINTR_RETRIES; attempt++)
	{
		rc = _recv(sock, (char*)data, ilength, 0);
		if (rc >= 0)
			return rc;
		if (WSAGetLastError() != WSAEINTR)
			return rc;
	}
	return rc;
}

static UINT16 rdpudp_clamp_mtu(UINT16 mtu)
{
	if (mtu < RDPUDP_MIN_MTU || mtu > RDPUDP_DEFAULT_MTU)
		return RDPUDP_MIN_MTU;
	return mtu;
}

static size_t rdpudp_connection_max_payload(const rdpUdpConnection* connection)
{
	const UINT16 wireMtu = connection ? rdpudp_clamp_mtu(connection->wireMtu) : RDPUDP_MIN_MTU;
	const size_t overhead = (connection && connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_3)
	                            ? RDPUDP2_MAX_WIRE_OVERHEAD
	                            : RDPUDP1_MAX_WIRE_OVERHEAD;
	if (wireMtu <= overhead)
		return 0;
	return (size_t)wireMtu - overhead;
}

static size_t rdpudp_lossy_dvc_pdu_budget_for_mtu(UINT16 negotiatedMtu)
{
	const UINT16 wireMtu = rdpudp_clamp_mtu(negotiatedMtu);
	const size_t overhead =
	    RDPUDP1_MAX_WIRE_OVERHEAD + RDPUDP_DTLS_RECORD_OVERHEAD + RDPTUNNEL_HEADER_LENGTH;
	if (wireMtu <= overhead + 64u)
		return 256u;
	return (size_t)wireMtu - overhead;
}

static BOOL rdpudp_sha256_cookie(const BYTE cookie[RDPUDP_COOKIE_LEN],
                                 BYTE hash[WINPR_SHA256_DIGEST_LENGTH])
{
	return winpr_Digest(WINPR_MD_SHA256, cookie, RDPUDP_COOKIE_LEN, hash,
	                    WINPR_SHA256_DIGEST_LENGTH);
}

static BOOL rdpudp_write_syn(wStream* s, UINT16 requestedProtocol,
                             const BYTE cookie[RDPUDP_COOKIE_LEN], UINT32* initialSequence)
{
	WINPR_ASSERT(s);
	WINPR_ASSERT(cookie);
	WINPR_ASSERT(initialSequence);

	UINT32 sequence = 0;
	if (winpr_RAND(&sequence, sizeof(sequence)) < 0)
		return FALSE;

	const BOOL lossy = requestedProtocol == INITIATE_REQUEST_PROTOCOL_UDPFECL;
	UINT16 flags = RDPUDP_FLAG_SYN | RDPUDP_FLAG_SYNEX;
	if (lossy)
		flags |= RDPUDP_FLAG_SYNLOSSY;

	if (!Stream_EnsureRemainingCapacity(s, RDPUDP_DEFAULT_MTU))
		return FALSE;

	/* RDP-UDP uses network byte order. */
	Stream_Write_UINT32_BE(s, 0xFFFFFFFFu);          /* snSourceAck */
	Stream_Write_UINT16_BE(s, RDPUDP_RECEIVE_WINDOW); /* uReceiveWindowSize */
	Stream_Write_UINT16_BE(s, flags);                /* uFlags */
	Stream_Write_UINT32_BE(s, sequence);             /* snInitialSequenceNumber */
	Stream_Write_UINT16_BE(s, RDPUDP_DEFAULT_MTU);   /* uUpStreamMtu */
	Stream_Write_UINT16_BE(s, RDPUDP_DEFAULT_MTU);   /* uDownStreamMtu */

	/* SYNEX advertises RDP-UDP v3 for reliable (UDP2) or v2 for lossy. */
	Stream_Write_UINT16_BE(s, RDPUDP_VERSION_INFO_VALID);
	Stream_Write_UINT16_BE(s, lossy ? RDPUDP_PROTOCOL_VERSION_2 : RDPUDP_PROTOCOL_VERSION_3);

	if (!lossy)
	{
		BYTE cookieHash[WINPR_SHA256_DIGEST_LENGTH] = { 0 };
		if (!rdpudp_sha256_cookie(cookie, cookieHash))
			return FALSE;
		Stream_Write(s, cookieHash, sizeof(cookieHash));
	}

	const size_t written = Stream_GetPosition(s);
	if (written > RDPUDP_DEFAULT_MTU)
		return FALSE;
	Stream_Zero(s, RDPUDP_DEFAULT_MTU - written);

	*initialSequence = sequence;
	return TRUE;
}

static BOOL rdpudp_wait_readable(SOCKET sock, int timeoutMs)
{
	if (sock == INVALID_SOCKET)
		return FALSE;
	if (timeoutMs < 0)
		timeoutMs = 0;

#if defined(_WIN32)
	WSAPOLLFD pfd = WINPR_C_ARRAY_INIT;
	pfd.fd = sock;
	pfd.events = POLLRDNORM;
	const int rc = WSAPoll(&pfd, 1, timeoutMs);
	return rc > 0 && (pfd.revents & (POLLRDNORM | POLLERR | POLLHUP)) != 0;
#else
	struct pollfd pfd = WINPR_C_ARRAY_INIT;
	pfd.fd = (int)sock;
	pfd.events = POLLIN;
	int rc = 0;
	for (unsigned attempt = 0; attempt <= RDPUDP_MAX_EINTR_RETRIES; attempt++)
	{
		rc = poll(&pfd, 1, timeoutMs);
		if (rc >= 0 || errno != EINTR)
			break;
	}
	return rc > 0 && (pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0;
#endif
}

static BOOL rdpudp_parse_syn_ack(const BYTE* data, size_t length, UINT32 initialSequence,
                                 rdpUdpClientBootstrapResult* result)
{
	WINPR_ASSERT(data);
	WINPR_ASSERT(result);

	if (length < 16)
		return FALSE;

	wStream sbuffer = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticConstInit(&sbuffer, data, length);
	if (!s)
		return FALSE;

	UINT32 sourceAck = 0;
	UINT16 window = 0;
	UINT16 flags = 0;
	UINT32 serverInitialSequence = 0;
	UINT16 upstreamMtu = 0;
	UINT16 downstreamMtu = 0;
	Stream_Read_UINT32_BE(s, sourceAck);
	Stream_Read_UINT16_BE(s, window);
	Stream_Read_UINT16_BE(s, flags);
	Stream_Read_UINT32_BE(s, serverInitialSequence);
	Stream_Read_UINT16_BE(s, upstreamMtu);
	Stream_Read_UINT16_BE(s, downstreamMtu);
	WINPR_UNUSED(window);

	const BOOL isSynAck = ((flags & (RDPUDP_FLAG_SYN | RDPUDP_FLAG_ACK)) ==
	                       (RDPUDP_FLAG_SYN | RDPUDP_FLAG_ACK));
	const BOOL ackMatches = sourceAck == initialSequence;
	const BOOL mtuOk = upstreamMtu >= RDPUDP_MIN_MTU && upstreamMtu <= RDPUDP_DEFAULT_MTU &&
	                   downstreamMtu >= RDPUDP_MIN_MTU && downstreamMtu <= RDPUDP_DEFAULT_MTU;

	if (!isSynAck || !ackMatches || !mtuOk)
		return FALSE;

	if ((flags & RDPUDP_FLAG_CORRELATION_ID) != 0)
	{
		if (!Stream_SafeSeek(s, 32))
			return FALSE;
	}

	result->negotiatedVersion = RDPUDP_PROTOCOL_VERSION_1;
	if ((flags & RDPUDP_FLAG_SYNEX) != 0 && Stream_GetRemainingLength(s) >= 4)
	{
		UINT16 synExFlags = 0;
		UINT16 udpVersion = 0;
		Stream_Read_UINT16_BE(s, synExFlags);
		Stream_Read_UINT16_BE(s, udpVersion);
		if ((synExFlags & RDPUDP_VERSION_INFO_VALID) != 0)
			result->negotiatedVersion = udpVersion;
	}

	result->synAckReceived = TRUE;
	result->serverInitialSequence = serverInitialSequence;
	result->upstreamMtu = upstreamMtu;
	return TRUE;
}

BOOL rdpudp_test_write_syn(wStream* s, UINT16 requestedProtocol,
                           const BYTE cookie[RDPUDP_COOKIE_LEN], UINT32* initialSequence)
{
	return rdpudp_write_syn(s, requestedProtocol, cookie, initialSequence);
}

BOOL rdpudp_test_parse_syn_ack(const BYTE* data, size_t length, UINT32 initialSequence,
                               rdpUdpClientBootstrapResult* result)
{
	return rdpudp_parse_syn_ack(data, length, initialSequence, result);
}

static BOOL rdpudp_route_supports_udp(const rdpRdp* rdp, TRANSPORT_LAYER* transportLayer,
                                      UINT32* proxyType)
{
	WINPR_ASSERT(rdp);
	WINPR_ASSERT(rdp->settings);
	WINPR_ASSERT(rdp->transport);
	WINPR_ASSERT(transportLayer);
	WINPR_ASSERT(proxyType);

	*transportLayer = transport_get_layer(rdp->transport);
	*proxyType = freerdp_settings_get_uint32(rdp->settings, FreeRDP_ProxyType);
	if (*proxyType != PROXY_TYPE_NONE && *proxyType != PROXY_TYPE_IGNORE)
		return FALSE;

	return *transportLayer == TRANSPORT_LAYER_TCP || *transportLayer == TRANSPORT_LAYER_TLS;
}

static SOCKET rdpudp_connect_socket(rdpRdp* rdp, int* lastSocketError, UINT32* failureStage)
{
	WINPR_ASSERT(rdp);
	WINPR_ASSERT(lastSocketError);
	WINPR_ASSERT(failureStage);
	*lastSocketError = 0;
	*failureStage = RDPUDP_CLIENT_FAILURE_SOCKET_CONNECT;

	TRANSPORT_LAYER transportLayer = TRANSPORT_LAYER_CLOSED;
	UINT32 proxyType = PROXY_TYPE_NONE;
	if (!rdpudp_route_supports_udp(rdp, &transportLayer, &proxyType))
	{
		*lastSocketError = WSAEOPNOTSUPP;
		*failureStage = RDPUDP_CLIENT_FAILURE_UNSUPPORTED_ROUTE;
		WLog_WARN(TAG, "RDP-UDP route unsupported transportLayer=%" PRIu32 " proxyType=%" PRIu32,
		          (UINT32)transportLayer, proxyType);
		return INVALID_SOCKET;
	}

	SOCKET tcpSocket = INVALID_SOCKET;
	if (!transport_get_socket(rdp->transport, &tcpSocket))
	{
		*lastSocketError = WSAENOTSOCK;
		return INVALID_SOCKET;
	}

	struct sockaddr_storage peer = WINPR_C_ARRAY_INIT;
	int peerLength = sizeof(peer);
	if (_getpeername(tcpSocket, (struct sockaddr*)&peer, &peerLength) != 0)
	{
		*lastSocketError = rdpudp_socket_error();
		return INVALID_SOCKET;
	}

	int expectedPeerLength = 0;
	if (peer.ss_family == AF_INET)
		expectedPeerLength = sizeof(struct sockaddr_in);
	else if (peer.ss_family == AF_INET6)
		expectedPeerLength = sizeof(struct sockaddr_in6);
	else
	{
		*lastSocketError = WSAEAFNOSUPPORT;
		return INVALID_SOCKET;
	}
	if (peerLength < expectedPeerLength)
	{
		*lastSocketError = WSAEINVAL;
		return INVALID_SOCKET;
	}
	peerLength = expectedPeerLength;

	SOCKET sock = _socket(peer.ss_family, SOCK_DGRAM, IPPROTO_UDP);
	if (sock == INVALID_SOCKET)
	{
		*lastSocketError = rdpudp_socket_error();
		return INVALID_SOCKET;
	}
	if (_connect(sock, (const struct sockaddr*)&peer, (int)peerLength) != 0)
	{
		*lastSocketError = rdpudp_socket_error();
		closesocket(sock);
		return INVALID_SOCKET;
	}
	*failureStage = RDPUDP_CLIENT_FAILURE_NONE;
	return sock;
}

SOCKET rdpudp_test_connect_socket(rdpRdp* rdp, int* lastSocketError, UINT32* failureStage)
{
	return rdpudp_connect_socket(rdp, lastSocketError, failureStage);
}

static void rdpudp_connection_init_sequences(rdpUdpConnection* connection,
                                             const rdpUdpClientBootstrapResult* result)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(result);

	connection->negotiatedVersion = result->negotiatedVersion;
	connection->wireMtu = rdpudp_clamp_mtu(result->upstreamMtu);
	connection->mtu = (long)(connection->wireMtu - RDPUDP1_MAX_WIRE_OVERHEAD);
	connection->receivedData = FALSE;
	connection->sentDelayAckInfo = FALSE;
	connection->aoaAnnounced = FALSE;
	connection->announcedAoA = 0;
	connection->deferAck = FALSE;
	connection->ackPending = FALSE;
	connection->unackedPackets = 0;

	if (connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_3)
	{
		/* MS-RDPEUDP2: data sequence starts at 100; channel sequence is 1-based;
		 * peer's data sequence base is learned from its first DATA / AoA packet. */
		connection->sendSequence = RDPUDP2_INITIAL_SEQUENCE;
		connection->codedSequence = RDPUDP2_INITIAL_SEQUENCE;
		connection->channelSequence = 1u;
		connection->recvChannelSequence = 1u;
		connection->recvSequence = 0u;
		connection->recvReadSequence = 0u;
		connection->recvAckHigh = 0u;
		connection->ackVectorStart = 0u;
		connection->recvSequenceInitialized = FALSE;
	}
	else
	{
		connection->sendSequence = result->initialSequence + 1u;
		connection->codedSequence = result->initialSequence + 1u;
		connection->recvSequence = result->serverInitialSequence;
		connection->recvReadSequence = result->serverInitialSequence;
		connection->recvAckHigh = result->serverInitialSequence;
		connection->ackVectorStart = result->serverInitialSequence + 1u;
		connection->channelSequence = 0u;
		connection->recvChannelSequence = 0u;
		connection->recvSequenceInitialized = TRUE;
	}
}

static void rdpudp_connection_free(rdpUdpConnection* connection)
{
	if (!connection)
		return;

	if (connection->sock != INVALID_SOCKET)
		closesocket(connection->sock);

	for (size_t x = 0; x < ARRAYSIZE(connection->pending); x++)
		free(connection->pending[x].payload);
	for (size_t x = 0; x < ARRAYSIZE(connection->recvSegments); x++)
		free(connection->recvSegments[x].payload);
	free(connection->readPayload);

	free(connection);
}

static BOOL rdpudp2_sequence_lt(UINT16 a, UINT16 b)
{
	return (INT16)(a - b) < 0;
}

static BOOL rdpudp2_sequence_le(UINT16 a, UINT16 b)
{
	return (INT16)(a - b) <= 0;
}

static BOOL rdpudp2_sequence_gt(UINT16 a, UINT16 b)
{
	return (INT16)(a - b) > 0;
}

static UINT16 rdpudp2_sequence_distance(UINT16 from, UINT16 to)
{
	return (UINT16)(to - from);
}

/* Windows channel sequence numbers are 1-based and wrap 65535 -> 1, never using 0. */
static UINT16 rdpudp2_channel_seq_next(UINT16 seq)
{
	return (seq == UINT16_MAX) ? 1u : (UINT16)(seq + 1u);
}

static UINT16 rdpudp2_channel_seq_distance(UINT16 from, UINT16 to)
{
	if (to >= from)
		return (UINT16)(to - from);
	return (UINT16)((UINT16_MAX - from) + to);
}

static BOOL rdpudp1_sequence_lt(UINT32 a, UINT32 b)
{
	return (INT32)(a - b) < 0;
}

static BOOL rdpudp1_sequence_le(UINT32 a, UINT32 b)
{
	return (INT32)(a - b) <= 0;
}

static BOOL rdpudp1_sequence_gt(UINT32 a, UINT32 b)
{
	return (INT32)(a - b) > 0;
}

static UINT32 rdpudp1_sequence_distance(UINT32 from, UINT32 to)
{
	return to - from;
}

UINT16 rdpudp_test_sequence16_distance(UINT16 from, UINT16 to)
{
	return rdpudp2_sequence_distance(from, to);
}

UINT32 rdpudp_test_sequence32_distance(UINT32 from, UINT32 to)
{
	return rdpudp1_sequence_distance(from, to);
}

/* [MS-RDPEUDP2] 2.2.1 PacketPrefixByte:
 * bit 0 = Reserved (0), bits 1..4 = Packet_Type_Index, bits 5..7 = Short_Packet_Length. */
static UINT8 rdpudp2_encode_prefix_byte(UINT8 packetType, UINT8 shortLength)
{
	return (UINT8)(((shortLength & 0x07u) << 5u) | ((packetType & 0x0Fu) << 1u));
}

static BOOL rdpudp2_decode_prefix_byte(UINT8 prefix, UINT8* packetType, UINT8* shortLength)
{
	if ((prefix & 0x01u) != 0)
		return FALSE;
	if (packetType)
		*packetType = (UINT8)((prefix >> 1u) & 0x0Fu);
	if (shortLength)
		*shortLength = (UINT8)((prefix >> 5u) & 0x07u);
	return TRUE;
}

UINT8 rdpudp_test_v3_encode_prefix(UINT8 packetType, UINT8 shortLength)
{
	return rdpudp2_encode_prefix_byte(packetType, shortLength);
}

BOOL rdpudp_test_v3_decode_prefix(UINT8 prefix, UINT8* packetType, UINT8* shortLength)
{
	return rdpudp2_decode_prefix_byte(prefix, packetType, shortLength);
}

static void rdpudp2_pending_clear(rdpUdpPendingPacket* packet)
{
	if (!packet)
		return;

	free(packet->payload);
	ZeroMemory(packet, sizeof(*packet));
}

static void rdpudp_pending_update_rtt(rdpUdpConnection* connection,
                                      const rdpUdpPendingPacket* packet)
{
	if (!connection || !connection->result || !packet || packet->retransmits != 0 ||
	    packet->lastSentMs == 0)
		return;
	const UINT64 now = GetTickCount64();
	if (now < packet->lastSentMs)
		return;
	const UINT64 sample = (now - packet->lastSentMs) * 1000u;
	connection->result->srttMicros = connection->result->srttMicros == 0
	                                     ? sample
	                                     : (connection->result->srttMicros * 7u + sample) / 8u;
}

static rdpUdpPendingPacket* rdpudp2_pending_find_by_data_seq(rdpUdpConnection* connection,
                                                             UINT16 dataSeq)
{
	WINPR_ASSERT(connection);
	for (size_t x = 0; x < ARRAYSIZE(connection->pending); x++)
	{
		rdpUdpPendingPacket* packet = &connection->pending[x];
		if (packet->inUse && (UINT16)packet->dataSequence == dataSeq)
			return packet;
	}

	return nullptr;
}

static rdpUdpPendingPacket* rdpudp1_pending_find_by_data_seq(rdpUdpConnection* connection,
                                                             UINT32 dataSeq)
{
	WINPR_ASSERT(connection);
	for (size_t x = 0; x < ARRAYSIZE(connection->pending); x++)
	{
		rdpUdpPendingPacket* packet = &connection->pending[x];
		if (packet->inUse && packet->dataSequence == dataSeq)
			return packet;
	}

	return nullptr;
}

static rdpUdpPendingPacket* rdpudp2_pending_find_free(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);
	for (size_t x = 0; x < ARRAYSIZE(connection->pending); x++)
	{
		if (!connection->pending[x].inUse)
			return &connection->pending[x];
	}

	return nullptr;
}

static UINT16 rdpudp2_sender_base(const rdpUdpConnection* connection,
                                  const rdpUdpPendingPacket* exclude, UINT16 fallbackSeq)
{
	WINPR_ASSERT(connection);
	UINT16 base = fallbackSeq;
	BOOL found = FALSE;
	for (size_t x = 0; x < ARRAYSIZE(connection->pending); x++)
	{
		const rdpUdpPendingPacket* packet = &connection->pending[x];
		if (!packet->inUse || packet == exclude)
			continue;
		const UINT16 seq = (UINT16)(packet->dataSequence & 0xFFFFu);
		if (!found || rdpudp2_sequence_lt(seq, base))
		{
			base = seq;
			found = TRUE;
		}
	}
	if (found && rdpudp2_sequence_lt(fallbackSeq, base))
		base = fallbackSeq;
	return base;
}

static rdpUdpRecvAckEntry* rdpudp2_recv_ack_find(rdpUdpConnection* connection, UINT16 dataSeq)
{
	WINPR_ASSERT(connection);
	rdpUdpRecvAckEntry* entry = &connection->recvAcks[dataSeq % RDPUDP2_RECV_WINDOW];
	return (entry->inUse && entry->dataSequence == dataSeq) ? entry : nullptr;
}

static void rdpudp2_recv_ack_clear(rdpUdpConnection* connection, UINT16 dataSeq)
{
	rdpUdpRecvAckEntry* entry = rdpudp2_recv_ack_find(connection, dataSeq);
	if (entry)
		ZeroMemory(entry, sizeof(*entry));
}

static void rdpudp2_recv_ack_clear_to(rdpUdpConnection* connection, UINT16 dataSeq)
{
	WINPR_ASSERT(connection);

	for (size_t x = 0; x < ARRAYSIZE(connection->recvAcks); x++)
	{
		rdpUdpRecvAckEntry* entry = &connection->recvAcks[x];
		if (entry->inUse && rdpudp2_sequence_le(entry->dataSequence, dataSeq))
			ZeroMemory(entry, sizeof(*entry));
	}
}

static BOOL rdpudp2_recv_ack_received(const rdpUdpConnection* connection, UINT16 dataSeq)
{
	WINPR_ASSERT(connection);
	const rdpUdpRecvAckEntry* entry = &connection->recvAcks[dataSeq % RDPUDP2_RECV_WINDOW];
	return entry->inUse && entry->dataSequence == dataSeq;
}

static void rdpudp2_recv_ack_promote(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);

	for (;;)
	{
		const UINT16 nextSeq = (UINT16)((connection->recvSequence + 1u) & 0xFFFFu);
		if (!rdpudp2_recv_ack_received(connection, nextSeq))
			break;

		rdpudp2_recv_ack_clear(connection, nextSeq);
		connection->recvSequence = nextSeq;
	}

	if (!rdpudp2_sequence_gt((UINT16)connection->recvAckHigh,
	                         (UINT16)(connection->recvSequence & 0xFFFFu)))
		connection->recvAckHigh = (UINT16)(connection->recvSequence & 0xFFFFu);
}

static void rdpudp2_recv_ack_note(rdpUdpConnection* connection, UINT16 dataSeq)
{
	WINPR_ASSERT(connection);

	const UINT16 cumulative = (UINT16)(connection->recvSequence & 0xFFFFu);
	if (rdpudp2_sequence_le(dataSeq, cumulative))
		return;

	const UINT16 expected = (UINT16)(cumulative + 1u);
	const UINT16 distance = rdpudp2_sequence_distance(expected, dataSeq);
	if (distance >= RDPUDP2_RECV_WINDOW)
	{
		WLog_WARN(TAG,
		          "RDP-UDP2 receive ACK window overflow expected=%" PRIu16 " received=%" PRIu16,
		          expected, dataSeq);
		return;
	}

	rdpUdpRecvAckEntry* entry = &connection->recvAcks[dataSeq % RDPUDP2_RECV_WINDOW];
	entry->inUse = TRUE;
	entry->dataSequence = dataSeq;

	if (rdpudp2_sequence_gt(dataSeq, (UINT16)connection->recvAckHigh))
		connection->recvAckHigh = dataSeq;

	rdpudp2_recv_ack_promote(connection);
}

static void rdpudp2_recv_ack_apply_aoa(rdpUdpConnection* connection, UINT16 ackOfAcksSeq)
{
	WINPR_ASSERT(connection);
	if (!connection->recvSequenceInitialized)
		return;

	const UINT16 newCumulative = (UINT16)(ackOfAcksSeq - 1u);
	if (!rdpudp2_sequence_gt(newCumulative, (UINT16)(connection->recvSequence & 0xFFFFu)))
		return;

	connection->recvSequence = newCumulative;
	rdpudp2_recv_ack_clear_to(connection, newCumulative);
	rdpudp2_recv_ack_promote(connection);
}

static rdpUdpRecvSegment* rdpudp2_recv_segment_find(rdpUdpConnection* connection,
                                                    UINT32 channelSeq)
{
	WINPR_ASSERT(connection);

	for (size_t x = 0; x < ARRAYSIZE(connection->recvSegments); x++)
	{
		rdpUdpRecvSegment* segment = &connection->recvSegments[x];
		if (segment->inUse && segment->channelSequence == channelSeq)
			return segment;
	}

	return nullptr;
}

static rdpUdpRecvSegment* rdpudp2_recv_segment_find_free(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);

	for (size_t x = 0; x < ARRAYSIZE(connection->recvSegments); x++)
	{
		if (!connection->recvSegments[x].inUse)
			return &connection->recvSegments[x];
	}

	return nullptr;
}

static void rdpudp2_recv_segment_take(rdpUdpConnection* connection, rdpUdpRecvSegment* segment)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(segment);

	free(connection->readPayload);
	connection->readPayload = segment->payload;
	connection->readPayloadLength = segment->payloadLength;
	connection->readPayloadOffset = 0;
	segment->payload = nullptr;
	ZeroMemory(segment, sizeof(*segment));
	connection->recvChannelSequence = rdpudp2_channel_seq_next(connection->recvChannelSequence);
}

static BOOL rdpudp2_queue_channel_payload(rdpUdpConnection* connection, UINT16 channelSeq,
                                          const BYTE* payload, size_t payloadLength)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(payload || (payloadLength == 0));

	if (channelSeq == 0)
		return TRUE; /* Windows wraps 65535 -> 1 and never uses 0. */

	if (payloadLength == 0)
	{
		if (channelSeq == connection->recvChannelSequence)
			connection->recvChannelSequence =
			    rdpudp2_channel_seq_next(connection->recvChannelSequence);
		return TRUE;
	}

	const UINT16 expected = connection->recvChannelSequence;
	const UINT16 ahead = rdpudp2_channel_seq_distance(expected, channelSeq);
	if (ahead >= 0x8000u)
		return TRUE; /* Duplicate retransmission of a segment already delivered upstream. */

	if (ahead >= RDPUDP2_RECV_WINDOW)
	{
		WLog_WARN(TAG,
		          "RDP-UDP2 receive channel window overflow expected=%" PRIu16 " received=%" PRIu16,
		          expected, channelSeq);
		return FALSE;
	}

	if (rdpudp2_recv_segment_find(connection, channelSeq))
		return TRUE;

	rdpUdpRecvSegment* segment = rdpudp2_recv_segment_find_free(connection);
	if (!segment)
	{
		WLog_WARN(TAG, "RDP-UDP2 receive channel window is full");
		return FALSE;
	}

	BYTE* copy = (BYTE*)malloc(payloadLength);
	if (!copy)
		return FALSE;
	memcpy(copy, payload, payloadLength);

	segment->inUse = TRUE;
	segment->channelSequence = channelSeq;
	segment->payload = copy;
	segment->payloadLength = payloadLength;
	return TRUE;
}

static int rdpudp2_read_buffered_payload(rdpUdpConnection* connection, BYTE* data, size_t length)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(data);

	if (!connection->readPayload)
	{
		rdpUdpRecvSegment* next =
		    rdpudp2_recv_segment_find(connection, connection->recvChannelSequence);
		if (next)
			rdpudp2_recv_segment_take(connection, next);
	}

	if (!connection->readPayload)
		return 0;

	const size_t remaining = connection->readPayloadLength - connection->readPayloadOffset;
	const size_t copyLength = (remaining < length) ? remaining : length;
	if (copyLength > 0)
		memcpy(data, connection->readPayload + connection->readPayloadOffset, copyLength);

	connection->readPayloadOffset += copyLength;
	if (connection->readPayloadOffset >= connection->readPayloadLength)
	{
		free(connection->readPayload);
		connection->readPayload = nullptr;
		connection->readPayloadLength = 0;
		connection->readPayloadOffset = 0;
	}

	return WINPR_ASSERTING_INT_CAST(int, copyLength);
}

static void rdpudp2_pending_mark_acked(rdpUdpConnection* connection, UINT16 dataSeq)
{
	rdpUdpPendingPacket* packet = rdpudp2_pending_find_by_data_seq(connection, dataSeq);
	if (packet)
	{
		rdpudp_pending_update_rtt(connection, packet);
		rdpudp2_pending_clear(packet);
	}
}

static void rdpudp2_pending_mark_acked_to(rdpUdpConnection* connection, UINT16 dataSeq)
{
	WINPR_ASSERT(connection);
	for (size_t x = 0; x < ARRAYSIZE(connection->pending); x++)
	{
		rdpUdpPendingPacket* packet = &connection->pending[x];
		if (packet->inUse && rdpudp2_sequence_le((UINT16)packet->dataSequence, dataSeq))
		{
			rdpudp_pending_update_rtt(connection, packet);
			rdpudp2_pending_clear(packet);
		}
	}
}

static int rdpudp_connection_send_raw(rdpUdpConnection* connection, const BYTE* data, size_t length)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(data || (length == 0));

	if (connection->sock == INVALID_SOCKET)
		return -1;

	const int sent = rdpudp_send_retry(connection->sock, data, length);
	if (sent > 0)
	{
		connection->lastSendMs = GetTickCount64();
		if (connection->result)
		{
			connection->result->packetsSent++;
			connection->result->bytesSent += WINPR_ASSERTING_INT_CAST(UINT32, sent);
		}
	}
	else if (connection->result)
		connection->result->lastSocketError = rdpudp_socket_error();

	return sent;
}

static int rdpudp_connection_recv_raw(rdpUdpConnection* connection, BYTE* data, size_t length,
                                      int timeoutMs)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(data);

	if (connection->sock == INVALID_SOCKET)
		return 0;
	if (timeoutMs > 0 && !rdpudp_wait_readable(connection->sock, timeoutMs))
		return 0;

	const int received = rdpudp_recv_retry(connection->sock, data, length);
	if (received > 0)
	{
		connection->lastReceiveMs = GetTickCount64();
		if (connection->result)
		{
			connection->result->packetsReceived++;
			connection->result->bytesReceived += WINPR_ASSERTING_INT_CAST(UINT32, received);
		}
	}
	else if (received < 0)
	{
		const int err = WSAGetLastError();
		if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS || err == WSAEINTR)
			return 0;
		if (connection->result)
			connection->result->lastSocketError = err;
	}

	return received;
}

static UINT32 rdpudp1_retransmit_timeout_ms(const rdpUdpConnection* connection)
{
	return (connection && connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_1)
	           ? RDPUDP1_RETRANSMIT_TIMEOUT_V1_MS
	           : RDPUDP1_RETRANSMIT_TIMEOUT_V2_MS;
}

static BOOL rdpudp1_source_packet_received(rdpUdpConnection* connection, UINT32 sourceSeq)
{
	WINPR_ASSERT(connection);
	return rdpudp1_sequence_le(sourceSeq, connection->recvSequence) ||
	       rdpudp2_recv_segment_find(connection, sourceSeq) != nullptr;
}

/* [MS-RDPEUDP] 2.2.1.1 / 2.2.2.7: a run of n (1..64) datagrams encodes as (n - 1) in bits 0..5.
 * Before the peer's first data packet, the vector is empty (uAckVectorSize = 0 + 2 pad bytes). */
static BOOL rdpudp1_write_ack_vector(wStream* s, rdpUdpConnection* connection, size_t maxRoom)
{
	WINPR_ASSERT(s);
	WINPR_ASSERT(connection);

	if (!connection->receivedData)
	{
		if (!Stream_EnsureRemainingCapacity(s, 4))
			return FALSE;
		Stream_Write_UINT16_BE(s, 0); /* uAckVectorSize */
		Stream_Zero(s, 2);            /* DWORD alignment padding */
		return TRUE;
	}

	UINT32 highSeq = connection->recvAckHigh;
	if (rdpudp1_sequence_lt(highSeq, connection->recvSequence))
		highSeq = connection->recvSequence;

	UINT32 lowSeq = connection->ackVectorStart;
	if (rdpudp1_sequence_gt(lowSeq, highSeq))
		lowSeq = highSeq;
	if (rdpudp1_sequence_distance(lowSeq, highSeq) >= RDPUDP2_RECV_WINDOW)
		lowSeq = highSeq - (RDPUDP2_RECV_WINDOW - 1u);

	size_t vectorSize = 0;
	BYTE vector[RDPUDP2_RECV_WINDOW];
	BOOL haveRun = FALSE;
	UINT8 runState = 0;
	UINT8 runLength = 0;

	for (UINT32 seq = lowSeq;; seq++)
	{
		const UINT8 state = rdpudp1_source_packet_received(connection, seq) ? 0u : 3u;
		if (!haveRun)
		{
			haveRun = TRUE;
			runState = state;
			runLength = 1;
		}
		else if (state == runState && runLength < 64u)
		{
			runLength++;
		}
		else
		{
			if (vectorSize >= ARRAYSIZE(vector))
				break;
			vector[vectorSize++] = (BYTE)((runState << 6u) | ((runLength - 1u) & 0x3Fu));
			runState = state;
			runLength = 1;
		}
		if (seq == highSeq)
			break;
	}

	if (haveRun && vectorSize < ARRAYSIZE(vector))
		vector[vectorSize++] = (BYTE)((runState << 6u) | ((runLength - 1u) & 0x3Fu));

	if (vectorSize == 0)
		vector[vectorSize++] = 0u; /* state=0 (RECEIVED), run=1 -> encoded as 0 */

	/* Keep the newest elements if the full vector does not fit in maxRoom. */
	size_t skip = 0;
	while (vectorSize - skip > 1u)
	{
		const size_t count = vectorSize - skip;
		const size_t pad = (4u - ((sizeof(UINT16) + count) % 4u)) % 4u;
		if (sizeof(UINT16) + count + pad <= maxRoom)
			break;
		skip++;
	}

	const size_t outCount = vectorSize - skip;
	const size_t padding = (4u - ((sizeof(UINT16) + outCount) % 4u)) % 4u;
	if (!Stream_EnsureRemainingCapacity(s, sizeof(UINT16) + outCount + padding))
		return FALSE;

	Stream_Write_UINT16_BE(s, (UINT16)outCount);
	Stream_Write(s, &vector[skip], outCount);
	Stream_Zero(s, padding);
	connection->recvAckHigh = highSeq;
	return TRUE;
}

static BOOL rdpudp1_write_ack_fields(rdpUdpConnection* connection, wStream* s, UINT16 extraFlags,
                                     size_t maxAckRoom)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(s);

	if (!Stream_EnsureRemainingCapacity(s, 12))
		return FALSE;

	UINT32 sourceAck = connection->recvAckHigh;
	if (rdpudp1_sequence_lt(sourceAck, connection->recvSequence))
		sourceAck = connection->recvSequence;

	Stream_Write_UINT32_BE(s, sourceAck); /* snSourceAck */
	Stream_Write_UINT16_BE(s, RDPUDP_RECEIVE_WINDOW);
	Stream_Write_UINT16_BE(s, RDPUDP_FLAG_ACK | extraFlags);
	return rdpudp1_write_ack_vector(s, connection, maxAckRoom);
}

static BOOL rdpudp_send_connection_ack(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);

	const size_t wireMtu = rdpudp_clamp_mtu(connection->wireMtu);
	const size_t maxAckRoom = (wireMtu > 12u) ? (wireMtu - 12u) : 4u;
	BYTE stackBuf[RDPUDP_DEFAULT_MTU];
	wStream sbuf = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sbuf, stackBuf, wireMtu);

	if (!rdpudp1_write_ack_fields(connection, s, 0, maxAckRoom))
	{
		Stream_Free(s, TRUE);
		return FALSE;
	}

	const size_t length = Stream_GetPosition(s);
	const int sent = rdpudp_connection_send_raw(connection, Stream_Buffer(s), length);
	Stream_Free(s, TRUE);
	const BOOL ok = sent == WINPR_ASSERTING_INT_CAST(int, length);
	if (ok)
	{
		connection->ackPending = FALSE;
		connection->unackedPackets = 0;
	}
	return ok;
}

static void rdpudp1_pending_mark_acked(rdpUdpConnection* connection, UINT32 sourceSeq)
{
	rdpUdpPendingPacket* packet = rdpudp1_pending_find_by_data_seq(connection, sourceSeq);
	if (packet)
	{
		rdpudp_pending_update_rtt(connection, packet);
		rdpudp2_pending_clear(packet);
	}
}

static void rdpudp1_pending_mark_acked_to(rdpUdpConnection* connection, UINT32 sourceSeq)
{
	WINPR_ASSERT(connection);
	for (size_t x = 0; x < ARRAYSIZE(connection->pending); x++)
	{
		rdpUdpPendingPacket* packet = &connection->pending[x];
		if (packet->inUse && rdpudp1_sequence_le(packet->dataSequence, sourceSeq))
		{
			rdpudp_pending_update_rtt(connection, packet);
			rdpudp2_pending_clear(packet);
		}
	}
}

static BOOL rdpudp1_build_source_segment(rdpUdpConnection* connection, wStream* s, UINT32 sourceSeq,
                                         const BYTE* payload, size_t payloadLen)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(s);
	WINPR_ASSERT(payload || (payloadLen == 0));

	if (!rdpudp1_write_ack_fields(connection, s, RDPUDP_FLAG_DATA, RDPUDP1_DATA_ACK_ROOM))
		return FALSE;

	if (!Stream_EnsureRemainingCapacity(s, 8u + payloadLen))
		return FALSE;

	const UINT32 codedSeq = connection->codedSequence++;
	Stream_Write_UINT32_BE(s, codedSeq);
	Stream_Write_UINT32_BE(s, sourceSeq);
	if (payloadLen > 0)
		Stream_Write(s, payload, payloadLen);
	return TRUE;
}

static BOOL rdpudp1_send_source_segment(rdpUdpConnection* connection, UINT32 sourceSeq,
                                        const BYTE* payload, size_t payloadLen)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(payload || (payloadLen == 0));

	BYTE stackBuf[RDPUDP_DEFAULT_MTU + 64u];
	wStream sbuf = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sbuf, stackBuf, sizeof(stackBuf));

	if (!rdpudp1_build_source_segment(connection, s, sourceSeq, payload, payloadLen))
	{
		Stream_Free(s, TRUE);
		return FALSE;
	}

	const size_t length = Stream_GetPosition(s);
	const int sent = rdpudp_connection_send_raw(connection, Stream_Buffer(s), length);
	Stream_Free(s, TRUE);
	const BOOL ok = sent == WINPR_ASSERTING_INT_CAST(int, length);
	if (ok)
	{
		/* Every v1/v2 data segment piggybacks current ACK fields. */
		connection->ackPending = FALSE;
		connection->unackedPackets = 0;
	}
	return ok;
}

static BOOL rdpudp1_retransmit_packet(rdpUdpConnection* connection, rdpUdpPendingPacket* packet)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(packet);

	if (!packet->inUse || !packet->payload)
		return TRUE;

	if (packet->retransmits >= RDPUDP1_MAX_RETRANSMITS)
	{
		WLog_WARN(TAG, "RDP-UDP packet sourceSeq=%" PRIu32 " exceeded retransmit limit",
		          packet->dataSequence);
		return FALSE;
	}

	if (!rdpudp1_send_source_segment(connection, packet->dataSequence, packet->payload,
	                                 packet->payloadLength))
		return FALSE;

	packet->lastSentMs = GetTickCount64();
	packet->retransmits++;
	if (connection->result)
		connection->result->retransmits++;

	WLog_DBG(TAG, "RDP-UDP retransmit sourceSeq=%" PRIu32 " count=%" PRIu32, packet->dataSequence,
	         packet->retransmits);
	return TRUE;
}

static BOOL rdpudp1_retransmit_due(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);

	if (connection->lossy)
		return TRUE;

	const UINT64 now = GetTickCount64();
	const UINT32 retransmitTimeout = rdpudp1_retransmit_timeout_ms(connection);
	for (size_t x = 0; x < ARRAYSIZE(connection->pending); x++)
	{
		rdpUdpPendingPacket* packet = &connection->pending[x];
		if (!packet->inUse)
			continue;

		if (now >= packet->lastSentMs && now - packet->lastSentMs >= retransmitTimeout)
		{
			if (!rdpudp1_retransmit_packet(connection, packet))
				return FALSE;
		}
	}

	return TRUE;
}

static BOOL rdpudp1_maintenance(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);

	if (!rdpudp1_retransmit_due(connection))
		return FALSE;

	const UINT64 now = GetTickCount64();
	if (connection->lastReceiveMs > 0 && now >= connection->lastReceiveMs &&
	    now - connection->lastReceiveMs >= RDPUDP_IDLE_TIMEOUT_MS)
		return FALSE;
	const UINT64 lastActivity = (connection->lastSendMs > connection->lastKeepaliveMs)
	                                ? connection->lastSendMs
	                                : connection->lastKeepaliveMs;
	if ((lastActivity == 0) || (now < lastActivity) ||
	    (now - lastActivity < RDPUDP1_KEEPALIVE_INTERVAL_MS))
		return TRUE;

	const BOOL ok = rdpudp_send_connection_ack(connection);
	if (ok)
		connection->lastKeepaliveMs = now;
	return ok;
}

static BOOL rdpudp2_finalize_wire_packet(wStream* s, UINT8 packetType)
{
	WINPR_ASSERT(s);
	size_t totalLength = Stream_GetPosition(s);
	if (totalLength < 1)
		return FALSE;
	const size_t packetLength = totalLength - 1;
	if (packetLength < 7)
	{
		if (!Stream_EnsureRemainingCapacity(s, 7 - packetLength))
			return FALSE;
		Stream_Zero(s, 7 - packetLength);
		totalLength = Stream_GetPosition(s);
	}

	const UINT8 shortLength =
	    (packetLength < 7) ? WINPR_ASSERTING_INT_CAST(UINT8, packetLength) : 7u;
	BYTE* buffer = Stream_Buffer(s);
	buffer[0] = rdpudp2_encode_prefix_byte(packetType, shortLength);
	/* MS-RDPEUDP2 moves the prefix byte to byte 7 on the wire. */
	const BYTE tmp = buffer[0];
	buffer[0] = buffer[7];
	buffer[7] = tmp;
	return TRUE;
}

static BOOL rdpudp2_send_packet(rdpUdpConnection* connection, UINT8 packetType, UINT16 flags,
                                const BYTE* payload, size_t payloadLen)
{
	WINPR_ASSERT(connection);

	BYTE stackBuf[RDPUDP_DEFAULT_MTU + 64u];
	wStream sbuf = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sbuf, stackBuf, sizeof(stackBuf));

	if (!Stream_SetPosition(s, 1))
	{
		Stream_Free(s, TRUE);
		return FALSE;
	}

	if (!Stream_EnsureRemainingCapacity(s, 16u + payloadLen))
	{
		Stream_Free(s, TRUE);
		return FALSE;
	}

	const UINT16 header = (UINT16)((flags & 0x0FFFu) | (RDPUDP2_LOG_WINDOW << 12u));
	Stream_Write_UINT16(s, header);

	if ((flags & RDPUDP2_FLAG_ACK) != 0)
	{
		const UINT16 ackSeq = (UINT16)(connection->recvSequence & 0xFFFFu);
		Stream_Write_UINT16(s, ackSeq);
		Stream_Zero(s, 3);        /* receivedTS */
		Stream_Write_UINT8(s, 0); /* sendAckTimeGap */
		Stream_Write_UINT8(s, 0); /* no delayed ACK entries */
	}

	if ((flags & RDPUDP2_FLAG_DELAYACKINFO) != 0)
	{
		Stream_Write_UINT8(s, RDPUDP2_DEFAULT_MAX_DELAYED_ACKS);
		Stream_Write_UINT16(s, RDPUDP2_DEFAULT_DELAY_ACK_TIMEOUT_MS);
	}

	if ((flags & RDPUDP2_FLAG_DATA) != 0)
	{
		const UINT16 dataSeq = (UINT16)(connection->sendSequence++ & 0xFFFFu);
		const UINT16 channelSeq = connection->channelSequence;
		connection->channelSequence = rdpudp2_channel_seq_next(connection->channelSequence);
		Stream_Write_UINT16(s, dataSeq);
		Stream_Write_UINT16(s, channelSeq);
		if (payloadLen > 0)
			Stream_Write(s, payload, payloadLen);
	}

	if (!rdpudp2_finalize_wire_packet(s, packetType))
	{
		Stream_Free(s, TRUE);
		return FALSE;
	}

	const size_t totalLength = Stream_GetPosition(s);
	const int sent = rdpudp_connection_send_raw(connection, Stream_Buffer(s), totalLength);
	Stream_Free(s, TRUE);
	return sent == WINPR_ASSERTING_INT_CAST(int, totalLength);
}

static BOOL rdpudp2_send_data_segment(rdpUdpConnection* connection, UINT16 flags, UINT16 aoaSeq,
                                      UINT16 channelSeq, const BYTE* payload, size_t payloadLen,
                                      UINT16* dataSeq)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(payload || (payloadLen == 0));
	WINPR_ASSERT(dataSeq);

	BYTE stackBuf[RDPUDP_DEFAULT_MTU + 64u];
	wStream sbuf = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sbuf, stackBuf, sizeof(stackBuf));

	if (!Stream_SetPosition(s, 1))
	{
		Stream_Free(s, TRUE);
		return FALSE;
	}

	flags |= RDPUDP2_FLAG_DATA;
	if ((flags & RDPUDP2_FLAG_ACK) == 0)
		flags |= RDPUDP2_FLAG_NOACK;

	if (!Stream_EnsureRemainingCapacity(s, 16u + payloadLen))
	{
		Stream_Free(s, TRUE);
		return FALSE;
	}

	const UINT16 header = (UINT16)((flags & 0x0FFFu) | (RDPUDP2_LOG_WINDOW << 12u));
	Stream_Write_UINT16(s, header);

	if ((flags & RDPUDP2_FLAG_DELAYACKINFO) != 0)
	{
		Stream_Write_UINT8(s, RDPUDP2_DEFAULT_MAX_DELAYED_ACKS);
		Stream_Write_UINT16(s, RDPUDP2_DEFAULT_DELAY_ACK_TIMEOUT_MS);
	}

	if ((flags & RDPUDP2_FLAG_AOA) != 0)
	{
		Stream_Write_UINT16(s, aoaSeq);
		connection->announcedAoA = aoaSeq;
		connection->aoaAnnounced = TRUE;
	}

	*dataSeq = (UINT16)(connection->sendSequence++ & 0xFFFFu);
	Stream_Write_UINT16(s, *dataSeq);
	Stream_Write_UINT16(s, channelSeq);
	if (payloadLen > 0)
		Stream_Write(s, payload, payloadLen);

	if (!rdpudp2_finalize_wire_packet(s, RDPUDP2_PACKET_TYPE_DATA))
	{
		Stream_Free(s, TRUE);
		return FALSE;
	}

	const size_t totalLength = Stream_GetPosition(s);
	const int sent = rdpudp_connection_send_raw(connection, Stream_Buffer(s), totalLength);
	Stream_Free(s, TRUE);
	return sent == WINPR_ASSERTING_INT_CAST(int, totalLength);
}

static BOOL rdpudp2_send_ack(rdpUdpConnection* connection)
{
	if (!connection->recvSequenceInitialized)
		return TRUE;
	return rdpudp2_send_packet(connection, RDPUDP2_PACKET_TYPE_DATA, RDPUDP2_FLAG_ACK, nullptr, 0);
}

static BOOL rdpudp2_send_ack_vector(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);
	if (!connection->recvSequenceInitialized)
		return TRUE;

	const UINT16 baseSeq = (UINT16)((connection->recvSequence + 1u) & 0xFFFFu);
	const UINT16 highSeq = (UINT16)connection->recvAckHigh;
	if (!rdpudp2_sequence_gt(highSeq, (UINT16)(connection->recvSequence & 0xFFFFu)))
		return rdpudp2_send_ack(connection);

	const UINT16 seqCount = (UINT16)(rdpudp2_sequence_distance(baseSeq, highSeq) + 1u);
	const size_t rawVectorSize = (seqCount + 6u) / 7u;
	const UINT8 vectorSize =
	    WINPR_ASSERTING_INT_CAST(UINT8, rawVectorSize > 127u ? 127u : rawVectorSize);
	BYTE stackBuf[160];
	wStream sbuf = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sbuf, stackBuf, sizeof(stackBuf));

	if (!Stream_SetPosition(s, 1) || !Stream_EnsureRemainingCapacity(s, 8u + vectorSize))
	{
		Stream_Free(s, TRUE);
		return FALSE;
	}

	const UINT16 header =
	    (UINT16)((RDPUDP2_FLAG_ACKVEC & 0x0FFFu) | (RDPUDP2_LOG_WINDOW << 12u));
	Stream_Write_UINT16(s, header);
	Stream_Write_UINT16(s, baseSeq);
	Stream_Write_UINT8(s, vectorSize); /* no timestamp */
	for (UINT8 entryIndex = 0; entryIndex < vectorSize; entryIndex++)
	{
		UINT8 entry = 0;
		for (int bit = 0; bit < 7; bit++)
		{
			const UINT16 seq = (UINT16)(baseSeq + (entryIndex * 7u) + (UINT8)bit);
			if (rdpudp2_sequence_gt(seq, highSeq))
				break;
			if (rdpudp2_recv_ack_received(connection, seq))
				entry |= (UINT8)(1u << bit);
		}
		Stream_Write_UINT8(s, entry);
	}

	if (!rdpudp2_finalize_wire_packet(s, RDPUDP2_PACKET_TYPE_DATA))
	{
		Stream_Free(s, TRUE);
		return FALSE;
	}

	const size_t totalLength = Stream_GetPosition(s);
	const int sent = rdpudp_connection_send_raw(connection, Stream_Buffer(s), totalLength);
	Stream_Free(s, TRUE);
	return sent == WINPR_ASSERTING_INT_CAST(int, totalLength);
}

static BOOL rdpudp2_retransmit_packet(rdpUdpConnection* connection, rdpUdpPendingPacket* packet)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(packet);

	if (!packet->inUse || !packet->payload)
		return TRUE;

	if (packet->retransmits >= RDPUDP2_MAX_RETRANSMITS)
	{
		WLog_WARN(TAG,
		          "RDP-UDP2 packet channelSeq=%" PRIu16 " dataSeq=%" PRIu16
		          " exceeded retransmit limit",
		          packet->channelSequence, (UINT16)packet->dataSequence);
		return FALSE;
	}

	/* [MS-RDPEUDP2] 3.1.5.1.3: resend under a new data sequence number with AckOfAcks so the peer
	 * stops waiting for the abandoned data sequence number while preserving channelSequence. */
	const UINT16 nextSeq = (UINT16)(connection->sendSequence & 0xFFFFu);
	const UINT16 aoaBase = rdpudp2_sender_base(connection, packet, nextSeq);
	UINT16 newDataSeq = 0;
	if (!rdpudp2_send_data_segment(connection, RDPUDP2_FLAG_DATA | RDPUDP2_FLAG_AOA, aoaBase,
	                               packet->channelSequence, packet->payload, packet->payloadLength,
	                               &newDataSeq))
		return FALSE;

	packet->dataSequence = newDataSeq;
	packet->lastSentMs = GetTickCount64();
	packet->retransmits++;
	if (connection->result)
		connection->result->retransmits++;

	WLog_DBG(TAG,
	         "RDP-UDP2 retransmit channelSeq=%" PRIu16 " newDataSeq=%" PRIu16 " aoa=%" PRIu16
	         " count=%" PRIu32,
	         packet->channelSequence, (UINT16)packet->dataSequence, aoaBase, packet->retransmits);
	return TRUE;
}

static BOOL rdpudp2_retransmit_by_data_seq(rdpUdpConnection* connection, UINT16 dataSeq)
{
	rdpUdpPendingPacket* packet = rdpudp2_pending_find_by_data_seq(connection, dataSeq);
	return packet ? rdpudp2_retransmit_packet(connection, packet) : TRUE;
}

static BOOL rdpudp2_retransmit_due(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);

	const UINT64 now = GetTickCount64();
	for (size_t x = 0; x < ARRAYSIZE(connection->pending); x++)
	{
		rdpUdpPendingPacket* packet = &connection->pending[x];
		if (!packet->inUse)
			continue;

		if (now >= packet->lastSentMs &&
		    now - packet->lastSentMs >= RDPUDP2_RETRANSMIT_TIMEOUT_MS)
		{
			if (!rdpudp2_retransmit_packet(connection, packet))
				return FALSE;
		}
	}

	return TRUE;
}

static BOOL rdpudp2_send_receive_ack(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);
	if (!connection->recvSequenceInitialized)
		return TRUE;

	BOOL ok = FALSE;
	if (rdpudp2_sequence_gt((UINT16)connection->recvAckHigh,
	                        (UINT16)(connection->recvSequence & 0xFFFFu)))
		ok = rdpudp2_send_ack_vector(connection);
	else
		ok = rdpudp2_send_ack(connection);
	if (ok)
	{
		connection->ackPending = FALSE;
		connection->unackedPackets = 0;
	}
	return ok;
}

static BOOL rdpudp_connection_flush_ack(rdpUdpConnection* connection)
{
	if (!connection || !connection->ackPending)
		return TRUE;

	if (connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_3)
		return rdpudp2_send_receive_ack(connection);
	if (connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_1 ||
	    connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_2)
		return rdpudp_send_connection_ack(connection);
	connection->ackPending = FALSE;
	connection->unackedPackets = 0;
	return TRUE;
}

static BOOL rdpudp2_maintenance(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);

	if (!rdpudp2_retransmit_due(connection))
		return FALSE;

	const UINT64 now = GetTickCount64();
	if (connection->lastReceiveMs > 0 && now >= connection->lastReceiveMs &&
	    now - connection->lastReceiveMs >= RDPUDP_IDLE_TIMEOUT_MS)
		return FALSE;
	const UINT64 lastActivity = (connection->lastSendMs > connection->lastKeepaliveMs)
	                                ? connection->lastSendMs
	                                : connection->lastKeepaliveMs;
	if ((lastActivity == 0) || (now < lastActivity) ||
	    (now - lastActivity < RDPUDP2_KEEPALIVE_INTERVAL_MS))
		return TRUE;

	if (!connection->recvSequenceInitialized)
		return TRUE;

	if (!rdpudp2_send_receive_ack(connection))
		return FALSE;

	connection->lastKeepaliveMs = now;
	WLog_DBG(TAG, "RDP-UDP2 keepalive sent cumulativeSeq=%" PRIu16 " recvHigh=%" PRIu16,
	         (UINT16)(connection->recvSequence & 0xFFFFu), (UINT16)connection->recvAckHigh);
	return TRUE;
}

/* Processes a single raw RDP-UDP2 datagram (in place). Returns >0 bytes delivered, 0 if packet
 * was ignored or carried no deliverable payload, or -1 on fatal local/send/window error. */
static int rdpudp2_process_datagram(rdpUdpConnection* connection, BYTE* buffer, size_t received,
                                    BYTE* data, size_t length, BOOL sendReplyAck)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(buffer);

	/* Ignore short/malformed datagrams instead of tearing down an active tunnel. */
	if (received < 8)
		return 0;

	const BYTE tmp = buffer[0];
	buffer[0] = buffer[7];
	buffer[7] = tmp;

	UINT8 packetType = 0;
	UINT8 shortLength = 0;
	if (!rdpudp2_decode_prefix_byte(buffer[0], &packetType, &shortLength))
		return 0;
	if (packetType != RDPUDP2_PACKET_TYPE_DATA && packetType != RDPUDP2_PACKET_TYPE_DUMMY)
		return 0;

	size_t packetLength = received - 1u;
	if (shortLength > 0 && shortLength < 7u)
	{
		if ((size_t)shortLength > packetLength)
			return 0;
		packetLength = shortLength;
	}

	wStream sbuffer = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sbuffer, &buffer[1], packetLength);
	if (!Stream_CheckAndLogRequiredLength(TAG, s, 2))
		return 0;

	UINT16 header = 0;
	Stream_Read_UINT16(s, header);
	const UINT16 flags = header & 0x0FFFu;
	if (((flags & RDPUDP2_FLAG_ACK) != 0) && ((flags & RDPUDP2_FLAG_ACKVEC) != 0))
		return 0;

	if ((flags & RDPUDP2_FLAG_ACK) != 0)
	{
		if (!Stream_CheckAndLogRequiredLength(TAG, s, 7))
			return 0;
		UINT16 ackSeq = 0;
		Stream_Read_UINT16(s, ackSeq);
		Stream_Seek(s, 4);
		UINT8 ackMeta = 0;
		Stream_Read_UINT8(s, ackMeta);
		const UINT8 delayedAcks = ackMeta & 0x0Fu;
		if (!Stream_SafeSeek(s, delayedAcks))
			return 0;
		rdpudp2_pending_mark_acked_to(connection, ackSeq);
	}

	if ((flags & RDPUDP2_FLAG_OVERHEAD) != 0)
	{
		if (!Stream_SafeSeek(s, 1))
			return 0;
	}

	if ((flags & RDPUDP2_FLAG_DELAYACKINFO) != 0)
	{
		if (!Stream_SafeSeek(s, 3))
			return 0;
	}

	BOOL haveAoA = FALSE;
	UINT16 ackOfAcksSeq = 0;
	if ((flags & RDPUDP2_FLAG_AOA) != 0)
	{
		if (!Stream_CheckAndLogRequiredLength(TAG, s, 2))
			return 0;
		Stream_Read_UINT16(s, ackOfAcksSeq);
		haveAoA = TRUE;
	}

	BOOL hasData = FALSE;
	UINT16 dataSeq = 0;
	if ((flags & RDPUDP2_FLAG_DATA) != 0)
	{
		if (!Stream_CheckAndLogRequiredLength(TAG, s, 2))
			return 0;
		Stream_Read_UINT16(s, dataSeq);
		hasData = TRUE;
	}

	if ((flags & RDPUDP2_FLAG_ACKVEC) != 0)
	{
		if (!Stream_CheckAndLogRequiredLength(TAG, s, 3))
			return 0;

		UINT16 baseSeq = 0;
		UINT8 vectorMeta = 0;
		Stream_Read_UINT16(s, baseSeq);
		Stream_Read_UINT8(s, vectorMeta);

		const size_t vectorSize = vectorMeta & 0x7Fu;
		const BOOL timestampPresent = (vectorMeta & 0x80u) != 0;
		if (timestampPresent && !Stream_SafeSeek(s, 4))
			return 0;
		if (!Stream_CheckAndLogRequiredLength(TAG, s, vectorSize))
			return 0;

		/* Everything below baseSeq has been received by the peer. */
		rdpudp2_pending_mark_acked_to(connection, (UINT16)(baseSeq - 1u));

		UINT16 seq = baseSeq;
		for (size_t i = 0; i < vectorSize; i++)
		{
			UINT8 entry = 0;
			Stream_Read_UINT8(s, entry);
			if ((entry & 0x80u) == 0)
			{
				for (int bit = 0; bit < 7; bit++, seq++)
				{
					if ((entry & (1u << bit)) != 0)
						rdpudp2_pending_mark_acked(connection, seq);
					else if (sendReplyAck && !rdpudp2_retransmit_by_data_seq(connection, seq))
						return -1;
				}
			}
			else
			{
				const BOOL receivedState = (entry & 0x40u) != 0;
				const UINT8 runLength = entry & 0x3Fu;
				for (UINT8 run = 0; run < runLength; run++, seq++)
				{
					if (receivedState)
						rdpudp2_pending_mark_acked(connection, seq);
					else if (sendReplyAck && !rdpudp2_retransmit_by_data_seq(connection, seq))
						return -1;
				}
			}
		}
	}

	if (haveAoA && connection->recvSequenceInitialized)
		rdpudp2_recv_ack_apply_aoa(connection, ackOfAcksSeq);

	if (hasData)
	{
		if (!connection->recvSequenceInitialized)
		{
			/* Learn the peer's RDP-UDP2 dataSeq base from its first DATA/AoA packet. */
			UINT16 base = dataSeq;
			if (haveAoA && !rdpudp2_sequence_gt(ackOfAcksSeq, dataSeq) &&
			    rdpudp2_sequence_distance(ackOfAcksSeq, dataSeq) < 0x8000u)
				base = ackOfAcksSeq;
			connection->recvSequenceInitialized = TRUE;
			connection->recvSequence = (UINT16)(base - 1u);
			connection->recvAckHigh = (UINT16)(base - 1u);
			if (haveAoA && rdpudp2_sequence_gt(ackOfAcksSeq, base))
				rdpudp2_recv_ack_apply_aoa(connection, ackOfAcksSeq);
		}

		if (packetType == RDPUDP2_PACKET_TYPE_DATA)
		{
			if (!Stream_CheckAndLogRequiredLength(TAG, s, 2))
				return 0;

			UINT16 channelSeq = 0;
			Stream_Read_UINT16(s, channelSeq);
			const size_t payloadLength = Stream_GetRemainingLength(s);
			if (!rdpudp2_queue_channel_payload(connection, channelSeq, Stream_Pointer(s),
			                                   payloadLength))
				return -1;
		}

		const BOOL alreadyBelowAoA = haveAoA && rdpudp2_sequence_gt(ackOfAcksSeq, dataSeq);
		if (!alreadyBelowAoA)
			rdpudp2_recv_ack_note(connection, dataSeq);
		if (sendReplyAck)
		{
			const BOOL outOfOrder = rdpudp2_sequence_gt(
			    (UINT16)connection->recvAckHigh, (UINT16)(connection->recvSequence & 0xFFFFu));
			if (!connection->deferAck || outOfOrder ||
			    connection->unackedPackets + 1u >= RDPUDP_MAX_COALESCED_ACKS)
			{
				if (!rdpudp2_send_receive_ack(connection))
					return -1;
			}
			else
			{
				connection->ackPending = TRUE;
				connection->unackedPackets++;
			}
		}

		if (packetType == RDPUDP2_PACKET_TYPE_DATA && data && length > 0)
			return rdpudp2_read_buffered_payload(connection, data, length);
	}

	return 0;
}

static int rdpudp2_recv_payload(rdpUdpConnection* connection, BYTE* data, size_t length,
                                int timeoutMs)
{
	const int buffered = rdpudp2_read_buffered_payload(connection, data, length);
	if (buffered > 0)
		return buffered;

	BYTE buffer[RDPUDP_RECV_BUFFER_SIZE];
	const int received = rdpudp_connection_recv_raw(connection, buffer, sizeof(buffer), timeoutMs);
	if (received == 0)
	{
		if (!rdpudp_connection_flush_ack(connection))
			return -1;
		return rdpudp2_maintenance(connection) ? 0 : -1;
	}
	if (received < 0)
		return received;

	return rdpudp2_process_datagram(connection, buffer, WINPR_ASSERTING_INT_CAST(size_t, received),
	                                data, length, TRUE);
}

static BOOL rdpudp1_skip_ack_vector_padding(wStream* s, size_t vectorSize)
{
	WINPR_ASSERT(s);
	const size_t consumed = sizeof(UINT16) + vectorSize;
	const size_t padding = (4u - (consumed % 4u)) % 4u;
	return Stream_SafeSeek(s, padding);
}

/* [MS-RDPEUDP] 2.2.1.1: each ACK vector element encodes run of n (1..64) as (n - 1). */
static BOOL rdpudp1_process_ack_vector(rdpUdpConnection* connection, UINT32 sourceAck,
                                       const BYTE* vector, size_t vectorSize, BOOL allowRetransmit)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(vector || (vectorSize == 0));

	if (vectorSize == 0)
	{
		rdpudp1_pending_mark_acked_to(connection, sourceAck);
		return TRUE;
	}

	UINT32 totalRun = 0;
	for (size_t x = 0; x < vectorSize; x++)
		totalRun += (UINT32)(vector[x] & 0x3Fu) + 1u;

	if (totalRun == 0)
	{
		rdpudp1_pending_mark_acked(connection, sourceAck);
		return TRUE;
	}

	UINT32 seq = sourceAck - totalRun + 1u;
	for (size_t x = 0; x < vectorSize; x++)
	{
		const UINT8 entry = vector[x];
		const UINT8 state = entry >> 6u;
		const UINT8 runLength = (UINT8)((entry & 0x3Fu) + 1u);

		for (UINT8 run = 0; run < runLength; run++, seq++)
		{
			if (state == 0)
				rdpudp1_pending_mark_acked(connection, seq);
			else if (state == 3 && allowRetransmit)
			{
				if (connection->lossy)
					continue;
				rdpUdpPendingPacket* packet = rdpudp1_pending_find_by_data_seq(connection, seq);
				if (packet && !rdpudp1_retransmit_packet(connection, packet))
					return FALSE;
			}
		}
	}

	return TRUE;
}

static int rdpudp1_handle_ack(rdpUdpConnection* connection, wStream* s, UINT32 sourceAck,
                              BOOL allowRetransmit)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(s);

	if (!Stream_CheckAndLogRequiredLength(TAG, s, 2))
		return 0; /* malformed datagram: ignore */

	UINT16 vectorSize = 0;
	Stream_Read_UINT16_BE(s, vectorSize);
	if (vectorSize > 2048)
		return 0;
	if (!Stream_CheckAndLogRequiredLength(TAG, s, vectorSize))
		return 0;

	const BYTE* vector = Stream_Pointer(s);
	if (!Stream_SafeSeek(s, vectorSize))
		return 0;
	if (!rdpudp1_skip_ack_vector_padding(s, vectorSize))
		return 0;

	return rdpudp1_process_ack_vector(connection, sourceAck, vector, vectorSize, allowRetransmit)
	           ? 1
	           : -1;
}

static void rdpudp1_promote_receive_ack(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);

	for (;;)
	{
		const UINT32 nextSeq = connection->recvSequence + 1u;
		if (!rdpudp2_recv_segment_find(connection, nextSeq))
			break;
		connection->recvSequence = nextSeq;
	}

	if (rdpudp1_sequence_gt(connection->recvSequence, connection->recvAckHigh))
		connection->recvAckHigh = connection->recvSequence;
}

static void rdpudp1_drop_segments_up_to(rdpUdpConnection* connection, UINT32 maxSeq)
{
	WINPR_ASSERT(connection);
	for (size_t x = 0; x < ARRAYSIZE(connection->recvSegments); x++)
	{
		rdpUdpRecvSegment* segment = &connection->recvSegments[x];
		if (segment->inUse && rdpudp1_sequence_le(segment->channelSequence, maxSeq))
		{
			free(segment->payload);
			ZeroMemory(segment, sizeof(*segment));
		}
	}
}

static void rdpudp1_apply_ack_of_acks(rdpUdpConnection* connection, UINT32 resetSeqNum)
{
	WINPR_ASSERT(connection);

	if (connection->lossy && rdpudp1_sequence_gt(resetSeqNum, connection->recvSequence))
	{
		connection->recvSequence = resetSeqNum;
		if (rdpudp1_sequence_lt(connection->recvReadSequence, resetSeqNum))
			connection->recvReadSequence = resetSeqNum;
		rdpudp1_drop_segments_up_to(connection, resetSeqNum);
		rdpudp1_promote_receive_ack(connection);
	}

	const UINT32 newStart = resetSeqNum + 1u;
	if (rdpudp1_sequence_gt(newStart, connection->ackVectorStart) &&
	    rdpudp1_sequence_le(newStart, connection->recvSequence + 1u))
		connection->ackVectorStart = newStart;
}

static BOOL rdpudp1_queue_source_payload(rdpUdpConnection* connection, UINT32 sourceSeq,
                                         const BYTE* payload, size_t payloadLength)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(payload || (payloadLength == 0));

	/* 0 is a valid 32-bit sequence number after 0xFFFFFFFF wrap-around. */
	if (rdpudp1_sequence_le(sourceSeq, connection->recvReadSequence))
		return TRUE;

	const UINT32 expected = connection->recvReadSequence + 1u;
	if (rdpudp1_sequence_distance(expected, sourceSeq) >= RDPUDP2_RECV_WINDOW)
	{
		WLog_WARN(TAG,
		          "RDP-UDP receive source window overflow expected=%" PRIu32 " received=%" PRIu32,
		          expected, sourceSeq);
		return FALSE;
	}

	if (rdpudp2_recv_segment_find(connection, sourceSeq))
		return TRUE;

	if (rdpudp1_sequence_gt(sourceSeq, connection->recvAckHigh))
		connection->recvAckHigh = sourceSeq;
	if (connection->lossy && sourceSeq != expected && connection->lossyOutOfOrderSinceMs == 0)
		connection->lossyOutOfOrderSinceMs = GetTickCount64();

	rdpUdpRecvSegment* segment = rdpudp2_recv_segment_find_free(connection);
	if (!segment)
	{
		WLog_WARN(TAG, "RDP-UDP receive source window is full");
		return FALSE;
	}

	BYTE* copy = nullptr;
	if (payloadLength > 0)
	{
		copy = (BYTE*)malloc(payloadLength);
		if (!copy)
			return FALSE;
		memcpy(copy, payload, payloadLength);
	}

	segment->inUse = TRUE;
	segment->channelSequence = sourceSeq;
	segment->payload = copy;
	segment->payloadLength = payloadLength;

	rdpudp1_promote_receive_ack(connection);
	if (rdpudp1_sequence_le(sourceSeq, connection->recvSequence))
		connection->lossyOutOfOrderSinceMs = 0;
	return TRUE;
}

static void rdpudp1_recv_segment_take(rdpUdpConnection* connection, rdpUdpRecvSegment* segment)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(segment);

	free(connection->readPayload);
	connection->readPayload = segment->payload;
	connection->readPayloadLength = segment->payloadLength;
	connection->readPayloadOffset = 0;
	connection->recvReadSequence = segment->channelSequence;
	segment->payload = nullptr;
	ZeroMemory(segment, sizeof(*segment));
}

static rdpUdpRecvSegment* rdpudp1_find_next_received_segment(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);

	const UINT32 expected = connection->recvReadSequence + 1u;
	rdpUdpRecvSegment* best = nullptr;
	UINT32 bestDistance = UINT32_MAX;
	for (size_t x = 0; x < ARRAYSIZE(connection->recvSegments); x++)
	{
		rdpUdpRecvSegment* segment = &connection->recvSegments[x];
		if (!segment->inUse || rdpudp1_sequence_le(segment->channelSequence, expected))
			continue;

		const UINT32 distance = rdpudp1_sequence_distance(expected, segment->channelSequence);
		if (!best || distance < bestDistance)
		{
			best = segment;
			bestDistance = distance;
		}
	}

	return best;
}

static BOOL rdpudp1_lossy_skip_missing_if_due(rdpUdpConnection* connection)
{
	WINPR_ASSERT(connection);

	if (!connection->lossy || connection->lossyOutOfOrderSinceMs == 0)
		return FALSE;

	const UINT64 now = GetTickCount64();
	if (now >= connection->lossyOutOfOrderSinceMs &&
	    now - connection->lossyOutOfOrderSinceMs < RDPUDP1_LOSSY_OUT_OF_ORDER_TIMEOUT_MS)
		return FALSE;

	rdpUdpRecvSegment* next = rdpudp1_find_next_received_segment(connection);
	if (!next)
	{
		connection->lossyOutOfOrderSinceMs = 0;
		return FALSE;
	}

	const UINT32 missingFrom = connection->recvReadSequence + 1u;
	const UINT32 missingTo = next->channelSequence - 1u;
	const UINT32 skippedCount = rdpudp1_sequence_distance(missingFrom, missingTo) + 1u;
	connection->recvReadSequence = missingTo;
	if (rdpudp1_sequence_lt(connection->recvSequence, missingTo))
		connection->recvSequence = missingTo;
	rdpudp1_promote_receive_ack(connection);
	if (rdpudp1_sequence_lt(connection->ackVectorStart, connection->recvSequence))
		connection->ackVectorStart = connection->recvSequence;
	if (connection->result)
		connection->result->droppedPackets += skippedCount;
	connection->lossyOutOfOrderSinceMs = 0;
	WLog_DBG(TAG,
	         "RDP-UDP-L skipped missing sourceSeq range %" PRIu32 "-%" PRIu32
	         " after out-of-order timeout",
	         missingFrom, missingTo);
	return TRUE;
}

static int rdpudp1_read_buffered_payload(rdpUdpConnection* connection, BYTE* data, size_t length)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(data);

	if (!connection->readPayload)
	{
		rdpUdpRecvSegment* next =
		    rdpudp2_recv_segment_find(connection, connection->recvReadSequence + 1u);
		if (next)
			rdpudp1_recv_segment_take(connection, next);
	}

	if (!connection->readPayload && connection->lossy && connection->lossyOutOfOrderSinceMs == 0 &&
	    rdpudp1_find_next_received_segment(connection) != nullptr)
		connection->lossyOutOfOrderSinceMs = GetTickCount64();

	if (!connection->readPayload && rdpudp1_lossy_skip_missing_if_due(connection))
	{
		rdpUdpRecvSegment* next =
		    rdpudp2_recv_segment_find(connection, connection->recvReadSequence + 1u);
		if (next)
			rdpudp1_recv_segment_take(connection, next);
	}

	if (!connection->readPayload)
		return 0;

	const size_t remaining = connection->readPayloadLength - connection->readPayloadOffset;
	const size_t copyLength = (remaining < length) ? remaining : length;
	if (copyLength > 0)
		memcpy(data, connection->readPayload + connection->readPayloadOffset, copyLength);

	connection->readPayloadOffset += copyLength;
	if (connection->readPayloadOffset >= connection->readPayloadLength)
	{
		free(connection->readPayload);
		connection->readPayload = nullptr;
		connection->readPayloadLength = 0;
		connection->readPayloadOffset = 0;
	}

	return WINPR_ASSERTING_INT_CAST(int, copyLength);
}

static int rdpudp1_process_datagram(rdpUdpConnection* connection, const BYTE* buffer,
                                    size_t received, BYTE* data, size_t length, BOOL sendReplyAck)
{
	WINPR_ASSERT(connection);
	WINPR_ASSERT(buffer);

	/* Ignore short/malformed datagrams rather than killing the active tunnel. */
	if (received < 8)
		return 0;

	wStream sbuffer = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticConstInit(&sbuffer, buffer, received);

	UINT32 sourceAck = 0;
	UINT16 window = 0;
	UINT16 flags = 0;
	Stream_Read_UINT32_BE(s, sourceAck);
	Stream_Read_UINT16_BE(s, window);
	Stream_Read_UINT16_BE(s, flags);
	WINPR_UNUSED(window);

	if ((flags & RDPUDP_FLAG_SYN) != 0)
	{
		/* Retransmitted SYN+ACK: peer missed our final handshake ACK. */
		if (sendReplyAck && !rdpudp_send_connection_ack(connection))
			return -1;
		return 0;
	}

	if ((flags & RDPUDP_FLAG_CORRELATION_ID) != 0)
	{
		if (!Stream_SafeSeek(s, 32))
			return 0;
	}

	if ((flags & RDPUDP_FLAG_ACK) != 0)
	{
		const int ackRc = rdpudp1_handle_ack(connection, s, sourceAck, sendReplyAck);
		if (ackRc <= 0)
			return ackRc;
	}

	if ((flags & RDPUDP_FLAG_FEC) != 0)
		return 0; /* FEC parity packets are not acknowledged; losses recover via retransmit. */

	if ((flags & RDPUDP_FLAG_ACK_OF_ACKS) != 0)
	{
		if (!Stream_CheckAndLogRequiredLength(TAG, s, 4))
			return 0;
		UINT32 resetSeqNum = 0;
		Stream_Read_UINT32_BE(s, resetSeqNum);
		rdpudp1_apply_ack_of_acks(connection, resetSeqNum);
	}

	if ((flags & RDPUDP_FLAG_DATA) == 0)
		return 0;

	if (!Stream_CheckAndLogRequiredLength(TAG, s, 8))
		return 0;

	UINT32 codedSeq = 0;
	UINT32 sourceSeq = 0;
	Stream_Read_UINT32_BE(s, codedSeq);
	Stream_Read_UINT32_BE(s, sourceSeq);
	WINPR_UNUSED(codedSeq);

	connection->receivedData = TRUE;
	const size_t payloadLength = Stream_GetRemainingLength(s);
	if (!rdpudp1_queue_source_payload(connection, sourceSeq, Stream_ConstPointer(s), payloadLength))
		return -1;

	if (sendReplyAck)
	{
		const BOOL outOfOrder = rdpudp1_sequence_gt(connection->recvAckHigh, connection->recvSequence);
		if (!connection->deferAck || outOfOrder ||
		    connection->unackedPackets + 1u >= RDPUDP_MAX_COALESCED_ACKS)
		{
			if (!rdpudp_send_connection_ack(connection))
				return -1;
		}
		else
		{
			connection->ackPending = TRUE;
			connection->unackedPackets++;
		}
	}

	if (data && length > 0)
		return rdpudp1_read_buffered_payload(connection, data, length);
	return 0;
}

static int rdpudp1_recv_payload(rdpUdpConnection* connection, BYTE* data, size_t length,
                                int timeoutMs)
{
	const int buffered = rdpudp1_read_buffered_payload(connection, data, length);
	if (buffered > 0)
		return buffered;

	BYTE buffer[RDPUDP_RECV_BUFFER_SIZE];
	const int received = rdpudp_connection_recv_raw(connection, buffer, sizeof(buffer), timeoutMs);
	if (received == 0)
	{
		if (!rdpudp_connection_flush_ack(connection))
			return -1;
		return rdpudp1_maintenance(connection) ? 0 : -1;
	}
	if (received < 0)
		return received;

	return rdpudp1_process_datagram(connection, buffer, WINPR_ASSERTING_INT_CAST(size_t, received),
	                                data, length, TRUE);
}

static int rdpudp_connection_write_payload(rdpUdpConnection* connection, const BYTE* data,
                                           size_t length)
{
	WINPR_ASSERT(connection);

	const size_t maxPayload = rdpudp_connection_max_payload(connection);
	if (maxPayload == 0)
		return -1;

	if (connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_1 ||
	    connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_2)
	{
		if (connection->lossy)
		{
			if (length == 0)
				return 0;
			if (length > maxPayload)
			{
				WLog_WARN(TAG,
				          "RDP-UDP-L datagram length %" PRIuz " exceeds payload MTU %" PRIuz
				          "; falling back to TCP",
				          length, maxPayload);
				return -1;
			}

			if (!rdpudp1_maintenance(connection))
				return -1;

			const UINT32 sourceSeq = connection->sendSequence++;
			return rdpudp1_send_source_segment(connection, sourceSeq, data, length)
			           ? WINPR_ASSERTING_INT_CAST(int, length)
			           : -1;
		}

		size_t offset = 0;
		while (offset < length)
		{
			if (!rdpudp1_maintenance(connection))
				return -1;

			const size_t chunk = ((length - offset) > maxPayload) ? maxPayload : (length - offset);
			rdpUdpPendingPacket* pending = rdpudp2_pending_find_free(connection);
			if (!pending)
			{
				if (!rdpudp1_retransmit_due(connection))
					return -1;
				pending = rdpudp2_pending_find_free(connection);
				if (!pending)
				{
					WLog_WARN(TAG, "RDP-UDP send window is full; cannot queue %" PRIuz " bytes",
					          chunk);
					return -1;
				}
			}

			BYTE* copy = (BYTE*)malloc(chunk);
			if (!copy)
				return -1;
			memcpy(copy, data + offset, chunk);

			const UINT32 sourceSeq = connection->sendSequence++;
			if (!rdpudp1_send_source_segment(connection, sourceSeq, data + offset, chunk))
			{
				free(copy);
				return -1;
			}

			pending->inUse = TRUE;
			pending->dataSequence = sourceSeq;
			pending->payload = copy;
			pending->payloadLength = chunk;
			pending->lastSentMs = GetTickCount64();
			pending->retransmits = 0;
			offset += chunk;
		}

		return WINPR_ASSERTING_INT_CAST(int, length);
	}

	if (connection->negotiatedVersion != RDPUDP_PROTOCOL_VERSION_3)
		return -1;

	size_t offset = 0;
	while (offset < length)
	{
		if (!rdpudp2_maintenance(connection))
			return -1;

		const size_t chunk = ((length - offset) > maxPayload) ? maxPayload : (length - offset);
		rdpUdpPendingPacket* pending = rdpudp2_pending_find_free(connection);
		if (!pending)
		{
			if (!rdpudp2_retransmit_due(connection))
				return -1;
			pending = rdpudp2_pending_find_free(connection);
			if (!pending)
			{
				WLog_WARN(TAG, "RDP-UDP2 send window is full; cannot queue %" PRIuz " bytes",
				          chunk);
				return -1;
			}
		}

		BYTE* copy = (BYTE*)malloc(chunk);
		if (!copy)
			return -1;
		memcpy(copy, data + offset, chunk);

		const UINT16 channelSeq = connection->channelSequence;
		connection->channelSequence = rdpudp2_channel_seq_next(connection->channelSequence);
		const UINT16 nextDataSeq = (UINT16)(connection->sendSequence & 0xFFFFu);
		const UINT16 aoaBase = rdpudp2_sender_base(connection, nullptr, nextDataSeq);
		UINT16 dataSeq = 0;
		UINT16 flags = RDPUDP2_FLAG_DATA;
		if (!connection->sentDelayAckInfo)
		{
			flags |= RDPUDP2_FLAG_DELAYACKINFO;
			connection->sentDelayAckInfo = TRUE;
		}
		if (!connection->aoaAnnounced || connection->announcedAoA != aoaBase)
			flags |= RDPUDP2_FLAG_AOA;
		if (!rdpudp2_send_data_segment(connection, flags, aoaBase, channelSeq, data + offset, chunk,
		                               &dataSeq))
		{
			free(copy);
			return -1;
		}

		pending->inUse = TRUE;
		pending->dataSequence = dataSeq;
		pending->channelSequence = channelSeq;
		pending->payload = copy;
		pending->payloadLength = chunk;
		pending->lastSentMs = GetTickCount64();
		pending->retransmits = 0;
		offset += chunk;
	}

	return WINPR_ASSERTING_INT_CAST(int, length);
}

static int rdpudp_connection_read_payload(rdpUdpConnection* connection, BYTE* data, size_t length,
                                          int timeoutMs)
{
	WINPR_ASSERT(connection);

	if (connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_1 ||
	    connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_2)
		return rdpudp1_recv_payload(connection, data, length, timeoutMs);

	if (connection->negotiatedVersion != RDPUDP_PROTOCOL_VERSION_3)
		return -1;

	return rdpudp2_recv_payload(connection, data, length, timeoutMs);
}

typedef struct
{
	rdpUdpConnection* connection;
	BOOL datagram;
} BIO_RDPUDP;

static int bio_rdpudp_write(BIO* bio, const char* buf, int size)
{
	BIO_RDPUDP* ptr = (BIO_RDPUDP*)BIO_get_data(bio);
	if (!ptr || !ptr->connection || !buf || size < 0)
		return -1;

	BIO_clear_flags(bio, BIO_FLAGS_WRITE | BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY);
	const int rc =
	    rdpudp_connection_write_payload(ptr->connection, (const BYTE*)buf, (size_t)size);
	if (rc < 0)
		BIO_clear_flags(bio, BIO_FLAGS_SHOULD_RETRY);
	return rc;
}

static int bio_rdpudp_read(BIO* bio, char* buf, int size)
{
	BIO_RDPUDP* ptr = (BIO_RDPUDP*)BIO_get_data(bio);
	if (!ptr || !ptr->connection || !buf || size <= 0)
		return -1;

	BIO_clear_flags(bio, BIO_FLAGS_WRITE | BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY);
	const int rc = rdpudp_connection_read_payload(ptr->connection, (BYTE*)buf, (size_t)size,
	                                              ptr->connection->readTimeoutMs);
	if (rc == 0)
	{
		BIO_set_flags(bio, BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY);
		return -1;
	}
	if (rc < 0)
		BIO_clear_flags(bio, BIO_FLAGS_SHOULD_RETRY);
	return rc;
}

static int bio_rdpudp_puts(BIO* bio, const char* str)
{
	if (!str)
		return 0;

	const size_t max = (INT_MAX > SIZE_MAX) ? SIZE_MAX : INT_MAX;
	const size_t size = strnlen(str, max);
	if (size >= max)
		return -1;
	return BIO_write(bio, str, (int)size);
}

static int bio_rdpudp_gets(WINPR_ATTR_UNUSED BIO* bio, WINPR_ATTR_UNUSED char* str,
                           WINPR_ATTR_UNUSED int size)
{
	return -2;
}

static INT64 rdpudp_timeval_to_ms_clamped(const struct timeval* tv)
{
	if (!tv || tv->tv_sec < 0 || tv->tv_usec < 0)
		return 0;
	if (tv->tv_sec == 0 && tv->tv_usec == 0)
		return 0;
	const INT64 maxSecs = (INT64_MAX / 1000LL) - 1LL;
	const INT64 secs = (INT64)tv->tv_sec > maxSecs ? maxSecs : (INT64)tv->tv_sec;
	return (secs * 1000LL) + ((INT64)tv->tv_usec / 1000LL);
}

static UINT64 rdpudp_next_timeout_deadline_ms(const struct timeval* tv)
{
	if (!tv || tv->tv_sec < 0 || tv->tv_usec < 0 || (tv->tv_sec == 0 && tv->tv_usec == 0))
		return 0;

	const UINT64 nowMono = GetTickCount64();
#if !defined(_WIN32)
	/* OpenSSL passes an absolute wall-clock struct timeval to BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT.
	 * Distinguish absolute epoch timestamps from small relative durations used in tests. */
	if (tv->tv_sec >= 86400)
	{
		struct timeval nowTv = WINPR_C_ARRAY_INIT;
		if (gettimeofday(&nowTv, nullptr) == 0)
		{
			const INT64 diffSec = (INT64)tv->tv_sec - (INT64)nowTv.tv_sec;
			const INT64 diffUsec = (INT64)tv->tv_usec - (INT64)nowTv.tv_usec;
			if (diffSec > (INT64_MAX / 1000LL) - 2LL)
				return nowMono + 60000ULL;
			const INT64 deltaMs = (diffSec * 1000LL) + (diffUsec / 1000LL);
			return deltaMs <= 0 ? nowMono : (nowMono + (UINT64)deltaMs);
		}
	}
#endif
	const INT64 relMs = rdpudp_timeval_to_ms_clamped(tv);
	return nowMono + (UINT64)(relMs > 0 ? relMs : 1);
}

static long bio_rdpudp_ctrl(BIO* bio, int cmd, long arg1, void* arg2)
{
	BIO_RDPUDP* ptr = (BIO_RDPUDP*)BIO_get_data(bio);
	rdpUdpConnection* connection = ptr ? ptr->connection : nullptr;

	switch (cmd)
	{
		case BIO_CTRL_FLUSH:
		case BIO_CTRL_DUP:
			return 1;
		case BIO_CTRL_PENDING:
		case BIO_CTRL_WPENDING:
			return 0;
		case BIO_CTRL_GET_CLOSE:
			return BIO_get_shutdown(bio);
		case BIO_CTRL_SET_CLOSE:
			BIO_set_shutdown(bio, (int)arg1);
			return 1;
#ifdef BIO_CTRL_DGRAM_QUERY_MTU
		case BIO_CTRL_DGRAM_QUERY_MTU:
#endif
#ifdef BIO_CTRL_DGRAM_GET_MTU
		case BIO_CTRL_DGRAM_GET_MTU:
#endif
#ifdef BIO_CTRL_DGRAM_GET_FALLBACK_MTU
		case BIO_CTRL_DGRAM_GET_FALLBACK_MTU:
#endif
			return connection ? connection->mtu : (RDPUDP_DEFAULT_MTU - RDPUDP1_MAX_WIRE_OVERHEAD);
#ifdef BIO_CTRL_DGRAM_SET_MTU
		case BIO_CTRL_DGRAM_SET_MTU:
			if (connection && arg1 > 0)
				connection->mtu = arg1;
			return arg1;
#endif
#ifdef BIO_CTRL_DGRAM_MTU_DISCOVER
		case BIO_CTRL_DGRAM_MTU_DISCOVER:
			return 1;
#endif
#ifdef BIO_CTRL_DGRAM_SET_RECV_TIMEOUT
		case BIO_CTRL_DGRAM_SET_RECV_TIMEOUT:
			/* Async BIO stays strictly non-blocking (readTimeoutMs == 0); record DTLS deadline. */
			if (connection && arg2)
			{
				const struct timeval* tv = (const struct timeval*)arg2;
				const INT64 timeoutMs = rdpudp_timeval_to_ms_clamped(tv);
				connection->dtlsRecvTimeoutMs = timeoutMs;
				connection->dtlsTimerExpired = FALSE;
				if (timeoutMs <= 0)
					connection->dtlsTimeoutDeadlineMs = 0;
				else
					connection->dtlsTimeoutDeadlineMs = GetTickCount64() + (UINT64)timeoutMs;
			}
			return 1;
#endif
#ifdef BIO_CTRL_DGRAM_GET_RECV_TIMEOUT
		case BIO_CTRL_DGRAM_GET_RECV_TIMEOUT:
			if (connection && arg2)
			{
				struct timeval* tv = (struct timeval*)arg2;
				const INT64 ms =
				    connection->dtlsRecvTimeoutMs > 0 ? connection->dtlsRecvTimeoutMs : 0;
				tv->tv_sec = (long)(ms / 1000LL);
				tv->tv_usec = (long)((ms % 1000LL) * 1000LL);
			}
			return 1;
#endif
#ifdef BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT
		case BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT:
			if (connection && arg2)
			{
				const struct timeval* tv = (const struct timeval*)arg2;
				connection->dtlsTimerExpired = FALSE;
				connection->dtlsTimeoutDeadlineMs = rdpudp_next_timeout_deadline_ms(tv);
			}
			return 1;
#endif
#ifdef BIO_CTRL_DGRAM_GET_RECV_TIMER_EXP
		case BIO_CTRL_DGRAM_GET_RECV_TIMER_EXP:
			if (connection)
			{
				if (connection->dtlsTimeoutDeadlineMs != 0 &&
				    GetTickCount64() >= connection->dtlsTimeoutDeadlineMs)
				{
					connection->dtlsTimerExpired = TRUE;
					connection->dtlsTimeoutDeadlineMs = 0;
				}
				const long expired = connection->dtlsTimerExpired ? 1 : 0;
				connection->dtlsTimerExpired = FALSE;
				return expired;
			}
			return 0;
#endif
#ifdef BIO_CTRL_DGRAM_MTU_EXCEEDED
		case BIO_CTRL_DGRAM_MTU_EXCEEDED:
			return 0;
#endif
		default:
			return 0;
	}
}

static int bio_rdpudp_new(BIO* bio)
{
	BIO_RDPUDP* ptr = (BIO_RDPUDP*)calloc(1, sizeof(BIO_RDPUDP));
	if (!ptr)
		return 0;

	BIO_set_data(bio, ptr);
	BIO_set_init(bio, 1);
	BIO_set_flags(bio, BIO_FLAGS_SHOULD_RETRY);
	return 1;
}

static int bio_rdpudp_free(BIO* bio)
{
	if (!bio)
		return 0;

	BIO_RDPUDP* ptr = (BIO_RDPUDP*)BIO_get_data(bio);
	free(ptr);
	BIO_set_data(bio, nullptr);
	BIO_set_init(bio, 0);
	return 1;
}

static INIT_ONCE g_RdpUdpBioOnce = INIT_ONCE_STATIC_INIT;
static BIO_METHOD* g_RdpUdpStreamBioMethods = nullptr;
static BIO_METHOD* g_RdpUdpDgramBioMethods = nullptr;

static BIO_METHOD* bio_rdpudp_create_method(BOOL datagram)
{
	BIO_METHOD* method = BIO_meth_new(datagram ? BIO_TYPE_DGRAM : BIO_TYPE_SOURCE_SINK,
	                                  datagram ? "RDPUDP-DGRAM" : "RDPUDP");
	if (!method)
		return nullptr;
	BIO_meth_set_write(method, bio_rdpudp_write);
	BIO_meth_set_read(method, bio_rdpudp_read);
	BIO_meth_set_puts(method, bio_rdpudp_puts);
	BIO_meth_set_gets(method, bio_rdpudp_gets);
	BIO_meth_set_ctrl(method, bio_rdpudp_ctrl);
	BIO_meth_set_create(method, bio_rdpudp_new);
	BIO_meth_set_destroy(method, bio_rdpudp_free);
	return method;
}

static BOOL CALLBACK bio_rdpudp_init_once(PINIT_ONCE once, PVOID param, PVOID* context)
{
	WINPR_UNUSED(once);
	WINPR_UNUSED(param);
	WINPR_UNUSED(context);

	g_RdpUdpStreamBioMethods = bio_rdpudp_create_method(FALSE);
	g_RdpUdpDgramBioMethods = bio_rdpudp_create_method(TRUE);
	return (g_RdpUdpStreamBioMethods != nullptr) && (g_RdpUdpDgramBioMethods != nullptr);
}

static BIO_METHOD* BIO_s_rdpudp(BOOL datagram)
{
	if (!InitOnceExecuteOnce(&g_RdpUdpBioOnce, bio_rdpudp_init_once, nullptr, nullptr))
		return nullptr;
	return datagram ? g_RdpUdpDgramBioMethods : g_RdpUdpStreamBioMethods;
}

static BIO* rdpudp_connection_new_bio(rdpUdpConnection* connection, BOOL datagram)
{
	BIO_METHOD* method = BIO_s_rdpudp(datagram);
	if (!method)
		return nullptr;
	BIO* bio = BIO_new(method);
	if (!bio)
		return nullptr;

	BIO_RDPUDP* ptr = (BIO_RDPUDP*)BIO_get_data(bio);
	if (!ptr)
	{
		BIO_free(bio);
		return nullptr;
	}

	ptr->connection = connection;
	ptr->datagram = datagram;
	return bio;
}

static BOOL rdpemt_write_tunnel_header_ex(wStream* s, UINT8 action, const BYTE* subHeader,
                                          size_t subHeaderLength, UINT16 payloadLength)
{
	WINPR_ASSERT(s);
	WINPR_ASSERT(subHeader || (subHeaderLength == 0));

	if (subHeaderLength > UINT8_MAX - RDPTUNNEL_HEADER_LENGTH)
		return FALSE;

	const UINT8 headerLength =
	    WINPR_ASSERTING_INT_CAST(UINT8, RDPTUNNEL_HEADER_LENGTH + subHeaderLength);
	if (!Stream_EnsureRemainingCapacity(s, (size_t)headerLength + payloadLength))
		return FALSE;

	Stream_Write_UINT8(s, action & 0x0Fu);
	Stream_Write_UINT16(s, payloadLength);
	Stream_Write_UINT8(s, headerLength);
	if (subHeaderLength > 0)
		Stream_Write(s, subHeader, subHeaderLength);
	return TRUE;
}

static BOOL rdpemt_write_tunnel_header(wStream* s, UINT8 action, UINT16 payloadLength)
{
	return rdpemt_write_tunnel_header_ex(s, action, nullptr, 0, payloadLength);
}

BOOL rdpudp_test_write_create_request(wStream* s, UINT32 requestId,
                                      const BYTE cookie[RDPUDP_COOKIE_LEN])
{
	WINPR_ASSERT(s);
	WINPR_ASSERT(cookie);
	if (!rdpemt_write_tunnel_header(s, RDPTUNNEL_ACTION_CREATEREQUEST,
	                                RDPTUNNEL_CREATE_REQUEST_PAYLOAD_LENGTH))
		return FALSE;
	Stream_Write_UINT32(s, requestId);
	Stream_Zero(s, 4);
	Stream_Write(s, cookie, RDPUDP_COOKIE_LEN);
	return TRUE;
}

static BOOL rdpemt_send_create_request(rdpTls* tls, UINT32 requestId,
                                       const BYTE cookie[RDPUDP_COOKIE_LEN])
{
	WINPR_ASSERT(tls);
	WINPR_ASSERT(cookie);

	BYTE stackBuf[RDPTUNNEL_HEADER_LENGTH + RDPTUNNEL_CREATE_REQUEST_PAYLOAD_LENGTH];
	wStream sbuf = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sbuf, stackBuf, sizeof(stackBuf));

	if (!rdpudp_test_write_create_request(s, requestId, cookie))
	{
		Stream_Free(s, TRUE);
		return FALSE;
	}

	const int written = freerdp_tls_write_all(tls, Stream_Buffer(s), Stream_GetPosition(s));
	const BOOL ok = written == WINPR_ASSERTING_INT_CAST(int, Stream_GetPosition(s));
	Stream_Free(s, TRUE);
	return ok;
}

#include "rdpudp_async.inc"

size_t rdpudp_tunnel_max_dvc_pdu_size(const rdpUdpTunnel* tunnel)
{
	if (!tunnel || !tunnel->connection)
		return CHANNEL_CHUNK_LENGTH;
	rdpUdpTunnel* mutableTunnel = (rdpUdpTunnel*)tunnel;
	EnterCriticalSection(&mutableTunnel->lock);
	const BOOL lossy = tunnel->connection->lossy;
	const UINT16 wireMtu = tunnel->connection->wireMtu;
	LeaveCriticalSection(&mutableTunnel->lock);
	if (!lossy)
		return CHANNEL_CHUNK_LENGTH;
	return rdpudp_lossy_dvc_pdu_budget_for_mtu(wireMtu);
}

BOOL rdpudp_tunnel_write_data(rdpUdpTunnel* tunnel, const BYTE* data, size_t length)
{
	if (!tunnel || (!data && (length > 0)) || length > UINT16_MAX)
		return FALSE;

	BOOL ok = FALSE;
	BYTE stackBuf[RDPTUNNEL_HEADER_LENGTH + CHANNEL_CHUNK_LENGTH];
	wStream sbuf = WINPR_C_ARRAY_INIT;
	wStream* s = (length <= CHANNEL_CHUNK_LENGTH)
	                 ? Stream_StaticInit(&sbuf, stackBuf, sizeof(stackBuf))
	                 : Stream_New(nullptr, RDPTUNNEL_HEADER_LENGTH + length);
	if (!s)
		return FALSE;

	if (!rdpemt_write_tunnel_header(s, RDPTUNNEL_ACTION_DATA, (UINT16)length))
		goto out;
	if (length > 0)
		Stream_Write(s, data, length);

	EnterCriticalSection(&tunnel->lock);
	if (tunnel->tls && !tunnel->aborted && tunnel->state == RDPUDP_TUNNEL_STATE_ACTIVE)
	{
		const int written =
		    freerdp_tls_write_all(tunnel->tls, Stream_Buffer(s), Stream_GetPosition(s));
		ok = written == WINPR_ASSERTING_INT_CAST(int, Stream_GetPosition(s));
	}
	LeaveCriticalSection(&tunnel->lock);

out:
	Stream_Free(s, TRUE);
	return ok;
}

BOOL rdpudp_tunnel_write_subheader(rdpUdpTunnel* tunnel, const BYTE* subHeader,
                                   size_t subHeaderLength)
{
	if (!tunnel || !subHeader || subHeaderLength == 0 ||
	    subHeaderLength > UINT8_MAX - RDPTUNNEL_HEADER_LENGTH)
		return FALSE;

	BOOL ok = FALSE;
	BYTE stackBuf[UINT8_MAX];
	wStream sbuf = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sbuf, stackBuf, sizeof(stackBuf));

	if (!rdpemt_write_tunnel_header_ex(s, RDPTUNNEL_ACTION_DATA, subHeader, subHeaderLength, 0))
		goto out;

	EnterCriticalSection(&tunnel->lock);
	if (tunnel->tls && !tunnel->aborted &&
	    (tunnel->state == RDPUDP_TUNNEL_STATE_READY ||
	     tunnel->state == RDPUDP_TUNNEL_STATE_ACTIVE))
	{
		const int written =
		    freerdp_tls_write_all(tunnel->tls, Stream_Buffer(s), Stream_GetPosition(s));
		ok = written == WINPR_ASSERTING_INT_CAST(int, Stream_GetPosition(s));
	}
	LeaveCriticalSection(&tunnel->lock);

out:
	Stream_Free(s, TRUE);
	return ok;
}

void rdpudp_tunnel_abort(rdpUdpTunnel* tunnel)
{
	if (!tunnel)
		return;

	EnterCriticalSection(&tunnel->lock);
	tunnel->aborted = TRUE;
	/* Detach and close socketEvent BEFORE closing the underlying UDP socket. */
	if (tunnel->socketEvent)
	{
		if (tunnel->connection && tunnel->connection->sock != INVALID_SOCKET)
			(void)WSAEventSelect(tunnel->connection->sock, tunnel->socketEvent, 0);
		if (!WSACloseEvent(tunnel->socketEvent))
			WLog_DBG(TAG, "WSACloseEvent failed during tunnel abort");
		tunnel->socketEvent = nullptr;
	}
	if (tunnel->connection && tunnel->connection->sock != INVALID_SOCKET)
	{
		closesocket(tunnel->connection->sock);
		tunnel->connection->sock = INVALID_SOCKET;
	}
	if (tunnel->state != RDPUDP_TUNNEL_STATE_FAILED)
		tunnel->state = RDPUDP_TUNNEL_STATE_CLOSED;
	LeaveCriticalSection(&tunnel->lock);
}

const rdpUdpClientBootstrapResult* rdpudp_tunnel_stats(const rdpUdpTunnel* tunnel)
{
	return tunnel ? &tunnel->result : nullptr;
}

void rdpudp_tunnel_free(rdpUdpTunnel* tunnel)
{
	if (!tunnel)
		return;

	rdpudp_tunnel_abort(tunnel);
	BIO_free(tunnel->pendingBio);
	freerdp_tls_free(tunnel->tls);
	rdpudp_connection_free(tunnel->connection);
	while (tunnel->rxQueuedFrames > 0)
	{
		wStream* s = tunnel->rxQueue[tunnel->rxQueueHead];
		tunnel->rxQueue[tunnel->rxQueueHead] = nullptr;
		tunnel->rxQueueHead = (tunnel->rxQueueHead + 1u) % RDPUDP_MAX_QUEUED_FRAMES;
		tunnel->rxQueuedFrames--;
		if (s)
			Stream_Release(s);
	}
	tunnel->rxQueuedBytes = 0;
	while (tunnel->autoDetectHead)
	{
		rdpUdpFrame* frame = tunnel->autoDetectHead;
		tunnel->autoDetectHead = frame->next;
		free(frame);
	}
	free(tunnel->wireBuffer);
	if (tunnel->lockInitialized)
		DeleteCriticalSection(&tunnel->lock);
	free(tunnel);
}

/* ------------------------------------------------------------------------------------------ */
/* Deterministic protocol unit-test hooks                                                     */
/* ------------------------------------------------------------------------------------------ */

BOOL rdpudp_test_v1_encode_ack_vector(BOOL receivedData, UINT32 ackVectorStart, UINT32 recvSequence,
                                      UINT32 recvAckHigh, const UINT32* presentSeqs,
                                      size_t presentCount, size_t maxRoom, BYTE* out,
                                      size_t outCapacity, size_t* outLength)
{
	if (!out || !outLength)
		return FALSE;
	*outLength = 0;

	rdpUdpConnection* conn = (rdpUdpConnection*)calloc(1, sizeof(*conn));
	if (!conn)
		return FALSE;

	conn->sock = INVALID_SOCKET;
	conn->wireMtu = RDPUDP_DEFAULT_MTU;
	conn->receivedData = receivedData;
	conn->ackVectorStart = ackVectorStart;
	conn->recvSequence = recvSequence;
	conn->recvAckHigh = recvAckHigh;

	for (size_t i = 0; i < presentCount && i < ARRAYSIZE(conn->recvSegments); i++)
	{
		conn->recvSegments[i].inUse = TRUE;
		conn->recvSegments[i].channelSequence = presentSeqs[i];
	}

	wStream* s = Stream_New(nullptr, outCapacity > 16 ? outCapacity : 16);
	BOOL ok = s != nullptr && rdpudp1_write_ack_vector(s, conn, maxRoom);
	if (ok)
	{
		const size_t pos = Stream_GetPosition(s);
		if (pos <= outCapacity)
		{
			memcpy(out, Stream_Buffer(s), pos);
			*outLength = pos;
		}
		else
			ok = FALSE;
	}

	Stream_Free(s, TRUE);
	rdpudp_connection_free(conn);
	return ok;
}

BOOL rdpudp_test_v1_decode_ack_vector(UINT32 sourceAck, const BYTE* vector, size_t vectorSize,
                                      const UINT32* pendingSeqs, size_t pendingCount,
                                      BOOL* ackedOut)
{
	if ((!vector && vectorSize > 0) || (!pendingSeqs && pendingCount > 0) ||
	    (!ackedOut && pendingCount > 0) || pendingCount > ARRAYSIZE(((rdpUdpConnection*)0)->pending))
		return FALSE;

	rdpUdpConnection* conn = (rdpUdpConnection*)calloc(1, sizeof(*conn));
	if (!conn)
		return FALSE;

	conn->sock = INVALID_SOCKET;
	conn->wireMtu = RDPUDP_DEFAULT_MTU;
	for (size_t i = 0; i < pendingCount; i++)
	{
		conn->pending[i].inUse = TRUE;
		conn->pending[i].dataSequence = pendingSeqs[i];
	}

	const BOOL ok = rdpudp1_process_ack_vector(conn, sourceAck, vector, vectorSize, FALSE);
	if (ok)
	{
		for (size_t i = 0; i < pendingCount; i++)
			ackedOut[i] = !conn->pending[i].inUse;
	}

	rdpudp_connection_free(conn);
	return ok;
}

BOOL rdpudp_test_v1_send_segment_large_ack_vector(UINT16 negotiatedMtu, size_t alternatingGaps,
                                                  size_t payloadLen, size_t* wireLenOut)
{
	rdpUdpConnection* conn = (rdpUdpConnection*)calloc(1, sizeof(*conn));
	if (!conn)
		return FALSE;

	conn->sock = INVALID_SOCKET;
	conn->negotiatedVersion = RDPUDP_PROTOCOL_VERSION_2;
	conn->wireMtu = rdpudp_clamp_mtu(negotiatedMtu);
	conn->receivedData = TRUE;
	conn->ackVectorStart = 100u;
	conn->recvSequence = 99u;
	conn->codedSequence = 1000u;

	const size_t maxSegs = ARRAYSIZE(conn->recvSegments);
	const size_t pairs = alternatingGaps > maxSegs ? maxSegs : alternatingGaps;
	UINT32 highest = 99u;
	for (size_t i = 0; i < pairs; i++)
	{
		const UINT32 seq = 100u + (UINT32)(i * 2u + 1u);
		conn->recvSegments[i].inUse = TRUE;
		conn->recvSegments[i].channelSequence = seq;
		highest = seq;
	}
	conn->recvAckHigh = highest;

	BYTE* payload = payloadLen > 0 ? (BYTE*)malloc(payloadLen) : nullptr;
	if (payloadLen > 0 && !payload)
	{
		rdpudp_connection_free(conn);
		return FALSE;
	}
	if (payload)
		memset(payload, 0x5A, payloadLen);

	wStream* s = Stream_New(nullptr, conn->wireMtu);
	BOOL ok = s != nullptr && rdpudp1_build_source_segment(conn, s, 500u, payload, payloadLen);
	if (ok && wireLenOut)
		*wireLenOut = Stream_GetPosition(s);

	Stream_Free(s, TRUE);
	free(payload);
	rdpudp_connection_free(conn);
	return ok;
}

BOOL rdpudp_test_v1_lossy_skip_missing(UINT32 initialSeq, UINT32 arrivedSeq, UINT32* recvSeqOut,
                                       UINT32* recvReadSeqOut, UINT64* droppedOut)
{
	rdpUdpConnection* conn = (rdpUdpConnection*)calloc(1, sizeof(*conn));
	if (!conn)
		return FALSE;

	rdpUdpClientBootstrapResult result = WINPR_C_ARRAY_INIT;
	conn->sock = INVALID_SOCKET;
	conn->negotiatedVersion = RDPUDP_PROTOCOL_VERSION_2;
	conn->lossy = TRUE;
	conn->wireMtu = RDPUDP_DEFAULT_MTU;
	conn->receivedData = TRUE;
	conn->recvSequence = initialSeq;
	conn->recvReadSequence = initialSeq;
	conn->recvAckHigh = initialSeq;
	conn->ackVectorStart = initialSeq + 1u;
	conn->result = &result;

	const BYTE sample[4] = { 1, 2, 3, 4 };
	BOOL ok = rdpudp1_queue_source_payload(conn, arrivedSeq, sample, sizeof(sample));
	if (ok)
	{
		/* Simulate out-of-order timeout having elapsed. */
		conn->lossyOutOfOrderSinceMs =
		    GetTickCount64() > (RDPUDP1_LOSSY_OUT_OF_ORDER_TIMEOUT_MS + 10u)
		        ? GetTickCount64() - (RDPUDP1_LOSSY_OUT_OF_ORDER_TIMEOUT_MS + 10u)
		        : 1u;
		BYTE out[8] = { 0 };
		const int delivered = rdpudp1_read_buffered_payload(conn, out, sizeof(out));
		ok = delivered == (int)sizeof(sample) && memcmp(out, sample, sizeof(sample)) == 0;
		if (recvSeqOut)
			*recvSeqOut = conn->recvSequence;
		if (recvReadSeqOut)
			*recvReadSeqOut = conn->recvReadSequence;
		if (droppedOut)
			*droppedOut = result.droppedPackets;
	}

	rdpudp_connection_free(conn);
	return ok;
}

BOOL rdpudp_test_v1_recv_edge_cases(void)
{
	rdpUdpConnection* conn = (rdpUdpConnection*)calloc(1, sizeof(*conn));
	if (!conn)
		return FALSE;

	rdpUdpClientBootstrapResult result = WINPR_C_ARRAY_INIT;
	result.negotiatedVersion = RDPUDP_PROTOCOL_VERSION_2;
	result.initialSequence = 50u;
	result.serverInitialSequence = 0xFFFFFFFDu;
	result.upstreamMtu = 1132u;
	conn->sock = INVALID_SOCKET;
	conn->lossy = TRUE;
	conn->result = &result;
	rdpudp_connection_init_sequences(conn, &result);

	BOOL ok = conn->wireMtu == 1132u && rdpudp_connection_max_payload(conn) == 1132u - 48u;

	/* 1. Short (<8 B) datagram must be ignored (return 0), NOT kill the tunnel (-1). */
	const BYTE shortPkt[3] = { 0xDE, 0xAD, 0xBE };
	BYTE out[32] = { 0 };
	if (rdpudp1_process_datagram(conn, shortPkt, sizeof(shortPkt), out, sizeof(out), FALSE) != 0)
		ok = FALSE;

	/* 2. Retransmitted SYN+ACK must return 0 (not fail). */
	BYTE synAck[16] = { 0 };
	wStream sb = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sb, synAck, sizeof(synAck));
	Stream_Write_UINT32_BE(s, 50u);
	Stream_Write_UINT16_BE(s, 1024u);
	Stream_Write_UINT16_BE(s, RDPUDP_FLAG_SYN | RDPUDP_FLAG_ACK);
	if (rdpudp1_process_datagram(conn, synAck, sizeof(synAck), out, sizeof(out), FALSE) != 0)
		ok = FALSE;

	/* 3. Sequence wrap across 0xFFFFFFFE -> 0xFFFFFFFF -> 0 -> 1 (sourceSeq == 0 delivered!). */
	const UINT32 seqs[4] = { 0xFFFFFFFEu, 0xFFFFFFFFu, 0u, 1u };
	for (size_t i = 0; i < 4 && ok; i++)
	{
		BYTE pkt[24] = { 0 };
		wStream psb = WINPR_C_ARRAY_INIT;
		wStream* ps = Stream_StaticInit(&psb, pkt, sizeof(pkt));
		Stream_Write_UINT32_BE(ps, 50u);
		Stream_Write_UINT16_BE(ps, 1024u);
		Stream_Write_UINT16_BE(ps, RDPUDP_FLAG_DATA);
		Stream_Write_UINT32_BE(ps, (UINT32)(100u + i));
		Stream_Write_UINT32_BE(ps, seqs[i]);
		Stream_Write_UINT8(ps, (BYTE)(0xA0u + i));
		const int n =
		    rdpudp1_process_datagram(conn, pkt, Stream_GetPosition(ps), out, sizeof(out), FALSE);
		if (n != 1 || out[0] != (BYTE)(0xA0u + i))
			ok = FALSE;
	}

	/* 4. ACK_OF_ACKS advances ackVectorStart (and lossy recvSequence). */
	BYTE aoaPkt[12] = { 0 };
	wStream asb = WINPR_C_ARRAY_INIT;
	wStream* as = Stream_StaticInit(&asb, aoaPkt, sizeof(aoaPkt));
	Stream_Write_UINT32_BE(as, 50u);
	Stream_Write_UINT16_BE(as, 1024u);
	Stream_Write_UINT16_BE(as, RDPUDP_FLAG_ACK_OF_ACKS);
	Stream_Write_UINT32_BE(as, 5u);
	if (rdpudp1_process_datagram(conn, aoaPkt, sizeof(aoaPkt), out, sizeof(out), FALSE) != 0 ||
	    conn->recvSequence != 5u || conn->ackVectorStart != 6u)
		ok = FALSE;

	rdpudp_connection_free(conn);
	return ok;
}

BOOL rdpudp_test_v3_sequence_and_wire(void)
{
	rdpUdpConnection* conn = (rdpUdpConnection*)calloc(1, sizeof(*conn));
	if (!conn)
		return FALSE;

	rdpUdpClientBootstrapResult result = WINPR_C_ARRAY_INIT;
	result.negotiatedVersion = RDPUDP_PROTOCOL_VERSION_3;
	result.initialSequence = 0x12345678u;
	result.serverInitialSequence = 0xCAFEBABEu;
	result.upstreamMtu = RDPUDP_DEFAULT_MTU;
	conn->sock = INVALID_SOCKET;
	conn->result = &result;
	rdpudp_connection_init_sequences(conn, &result);

	BOOL ok = conn->sendSequence == RDPUDP2_INITIAL_SEQUENCE && conn->channelSequence == 1u &&
	          conn->recvChannelSequence == 1u && !conn->recvSequenceInitialized;

	/* 1. Short (<8 B) datagram ignored (returns 0). */
	BYTE shortPkt[4] = { 0x01, 0x02, 0x03, 0x04 };
	BYTE out[32] = { 0 };
	if (rdpudp2_process_datagram(conn, shortPkt, sizeof(shortPkt), out, sizeof(out), FALSE) != 0)
		ok = FALSE;

	/* 2. Valid Windows UDP2 first DATA packet with 0xE0 prefix, AOA=498, dataSeq=500, chanSeq=1. */
	BYTE wire[32] = { 0 };
	wStream sb = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sb, wire, sizeof(wire));
	if (!Stream_SetPosition(s, 1))
		ok = FALSE;
	const UINT16 hdr =
	    (UINT16)((RDPUDP2_FLAG_DATA | RDPUDP2_FLAG_AOA) | (RDPUDP2_LOG_WINDOW << 12u));
	Stream_Write_UINT16(s, hdr);
	Stream_Write_UINT16(s, 498u); /* AOA */
	Stream_Write_UINT16(s, 500u); /* DataSeqNum */
	Stream_Write_UINT16(s, 1u);   /* ChannelSeqNum */
	const BYTE msg[5] = { 'H', 'E', 'L', 'L', 'O' };
	Stream_Write(s, msg, sizeof(msg));
	if (!rdpudp2_finalize_wire_packet(s, RDPUDP2_PACKET_TYPE_DATA))
		ok = FALSE;
	/* Byte 7 holds the prefix byte on the wire: shortLength=7, type=0 -> 0xE0. */
	if (wire[7] != 0xE0u)
		ok = FALSE;

	const int delivered =
	    rdpudp2_process_datagram(conn, wire, Stream_GetPosition(s), out, sizeof(out), FALSE);
	if (delivered != (int)sizeof(msg) || memcmp(out, msg, sizeof(msg)) != 0 ||
	    !conn->recvSequenceInitialized || (UINT16)conn->recvSequence != 497u ||
	    (UINT16)conn->recvAckHigh != 500u || conn->recvChannelSequence != 2u)
		ok = FALSE;

	/* 3. Dummy packet (packetType=8) with DATA dataSeq=501 must be accepted without channelSeq. */
	BYTE dummy[16] = { 0 };
	wStream dsb = WINPR_C_ARRAY_INIT;
	wStream* ds = Stream_StaticInit(&dsb, dummy, sizeof(dummy));
	if (!Stream_SetPosition(ds, 1))
		ok = FALSE;
	Stream_Write_UINT16(ds, (UINT16)(RDPUDP2_FLAG_DATA | (RDPUDP2_LOG_WINDOW << 12u)));
	Stream_Write_UINT16(ds, 501u);
	if (!rdpudp2_finalize_wire_packet(ds, RDPUDP2_PACKET_TYPE_DUMMY))
		ok = FALSE;
	/* layout = 4 -> shortLength=4, type=8 -> (4<<5)|(8<<1) = 0x80 | 0x10 = 0x90. */
	if (dummy[7] != 0x90u)
		ok = FALSE;
	if (rdpudp2_process_datagram(conn, dummy, Stream_GetPosition(ds), out, sizeof(out), FALSE) !=
	        0 ||
	    (UINT16)conn->recvAckHigh != 501u || conn->recvChannelSequence != 2u)
		ok = FALSE;

	/* 4. Reserved bit 0 set in prefix byte must be ignored. */
	BYTE badPrefix[12] = { 0 };
	badPrefix[7] = 0xE1u;
	if (rdpudp2_process_datagram(conn, badPrefix, sizeof(badPrefix), out, sizeof(out), FALSE) != 0)
		ok = FALSE;

	/* 5. Channel sequence wrap 0xFFFF -> 1 skips 0. */
	conn->recvChannelSequence = 0xFFFFu;
	const BYTE wrapMsg[2] = { 0x11, 0x22 };
	if (!rdpudp2_queue_channel_payload(conn, 0xFFFFu, wrapMsg, 1) ||
	    !rdpudp2_queue_channel_payload(conn, 1u, &wrapMsg[1], 1) ||
	    rdpudp2_read_buffered_payload(conn, out, 1) != 1 || out[0] != 0x11 ||
	    conn->recvChannelSequence != 1u ||
	    rdpudp2_read_buffered_payload(conn, out, 1) != 1 || out[0] != 0x22 ||
	    conn->recvChannelSequence != 2u)
		ok = FALSE;

	rdpudp_connection_free(conn);
	return ok;
}

BOOL rdpudp_test_dtls_bio_timers(void)
{
	rdpUdpConnection* conn = (rdpUdpConnection*)calloc(1, sizeof(*conn));
	if (!conn)
		return FALSE;

	conn->sock = INVALID_SOCKET;
	conn->lossy = TRUE;
	conn->readTimeoutMs = 0;
	conn->wireMtu = RDPUDP_DEFAULT_MTU;
	conn->mtu = RDPUDP_DEFAULT_MTU - RDPUDP1_MAX_WIRE_OVERHEAD;

	BIO* bio = rdpudp_connection_new_bio(conn, TRUE);
	if (!bio)
	{
		rdpudp_connection_free(conn);
		return FALSE;
	}

	BOOL ok = TRUE;
#ifdef BIO_CTRL_DGRAM_SET_RECV_TIMEOUT
	/* 1. Setting a positive DTLS recv timeout must NOT touch readTimeoutMs (stays 0). */
	struct timeval tv = { .tv_sec = 4, .tv_usec = 500000 };
	if (BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_RECV_TIMEOUT, 0, &tv) != 1 || conn->readTimeoutMs != 0 ||
	    conn->dtlsRecvTimeoutMs != 4500LL || conn->dtlsTimeoutDeadlineMs == 0)
		ok = FALSE;

	/* 2. Clearing with {0, 0} clears deadline and recv timeout. */
	struct timeval zero = { .tv_sec = 0, .tv_usec = 0 };
	if (BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_RECV_TIMEOUT, 0, &zero) != 1 ||
	    conn->readTimeoutMs != 0 || conn->dtlsRecvTimeoutMs != 0 ||
	    conn->dtlsTimeoutDeadlineMs != 0)
		ok = FALSE;
#endif
#ifdef BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT
	/* 3. Next timeout never blocks readTimeoutMs; expired deadline reports 1 then resets to 0. */
	struct timeval nextTv = { .tv_sec = 2, .tv_usec = 0 };
	if (BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT, 0, &nextTv) != 1 ||
	    conn->readTimeoutMs != 0 || conn->dtlsTimeoutDeadlineMs == 0)
		ok = FALSE;
	conn->dtlsTimeoutDeadlineMs = 1u; /* force past deadline */
#ifdef BIO_CTRL_DGRAM_GET_RECV_TIMER_EXP
	if (BIO_ctrl(bio, BIO_CTRL_DGRAM_GET_RECV_TIMER_EXP, 0, nullptr) != 1)
		ok = FALSE;
	if (BIO_ctrl(bio, BIO_CTRL_DGRAM_GET_RECV_TIMER_EXP, 0, nullptr) != 0)
		ok = FALSE;
#endif
	if (BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT, 0, &zero) != 1 ||
	    conn->dtlsTimeoutDeadlineMs != 0)
		ok = FALSE;
#endif

	BIO_free(bio);
	rdpudp_connection_free(conn);
	return ok;
}

BOOL rdpudp_test_rdpemt_wire_frames(size_t framePayloadLen, BOOL withSubHeader,
                                    size_t* queuedFramesOut, size_t* queuedBytesOut,
                                    size_t* autoDetectCountOut)
{
	if (framePayloadLen > UINT16_MAX)
		return FALSE;

	rdpUdpTunnel* tunnel = (rdpUdpTunnel*)calloc(1, sizeof(*tunnel));
	if (!tunnel)
		return FALSE;
	InitializeCriticalSection(&tunnel->lock);
	tunnel->lockInitialized = TRUE;
	tunnel->state = RDPUDP_TUNNEL_STATE_ACTIVE;

	const BYTE subHeader[4] = { 4, RDPTUNNEL_SUBHEADER_AUTODETECT_REQUEST, 0x12, 0x34 };
	const size_t subLen = withSubHeader ? sizeof(subHeader) : 0;
	const size_t totalLen = RDPTUNNEL_HEADER_LENGTH + subLen + framePayloadLen;
	wStream* s = Stream_New(nullptr, totalLen);
	if (!s)
	{
		rdpudp_tunnel_free(tunnel);
		return FALSE;
	}

	BOOL ok = rdpemt_write_tunnel_header_ex(s, RDPTUNNEL_ACTION_DATA,
	                                        withSubHeader ? subHeader : nullptr, subLen,
	                                        (UINT16)framePayloadLen);
	if (ok && framePayloadLen > 0)
	{
		if (!Stream_EnsureRemainingCapacity(s, framePayloadLen))
			ok = FALSE;
		else
		{
			memset(Stream_Pointer(s), 0x42, framePayloadLen);
			Stream_Seek(s, framePayloadLen);
		}
	}

	if (ok)
	{
		/* Exercise the actual rdpudp_async_read_plaintext growth path past 61,699 bytes and EOF. */
		BIO* memBio = BIO_new(BIO_s_mem());
		if (!memBio)
			ok = FALSE;
		else
		{
			rdpTls fakeTls = WINPR_C_ARRAY_INIT;
			fakeTls.bio = memBio;
			tunnel->tls = &fakeTls;

			const BYTE* src = Stream_Buffer(s);
			size_t offset = 0;
			(void)BIO_set_mem_eof_return(memBio, -1);
			while (offset < totalLen && ok)
			{
				const size_t step = (totalLen - offset > 4096u) ? 4096u : (totalLen - offset);
				if (BIO_write(memBio, src + offset, WINPR_ASSERTING_INT_CAST(int, step)) !=
				    WINPR_ASSERTING_INT_CAST(int, step))
				{
					ok = FALSE;
					break;
				}
				offset += step;
				if (!rdpudp_async_read_plaintext(tunnel))
					ok = FALSE;
			}
			/* Verify EOF (rc == 0, no retry) returns FALSE instead of treating tunnel as alive. */
			if (ok)
			{
				(void)BIO_set_mem_eof_return(memBio, 0);
				if (rdpudp_async_read_plaintext(tunnel))
					ok = FALSE;
			}
			tunnel->tls = nullptr;
			BIO_free(memBio);
		}
	}

	if (ok)
	{
		if (tunnel->wireLength != 0)
			ok = FALSE;
		if (queuedFramesOut)
			*queuedFramesOut = tunnel->rxQueuedFrames;
		if (queuedBytesOut)
			*queuedBytesOut = tunnel->rxQueuedBytes;
		if (autoDetectCountOut)
			*autoDetectCountOut = tunnel->autoDetectQueuedFrames;
	}

	Stream_Free(s, TRUE);
	rdpudp_tunnel_free(tunnel);
	return ok;
}

size_t rdpudp_test_lossy_max_dvc_pdu_size(UINT16 negotiatedMtu)
{
	return rdpudp_lossy_dvc_pdu_budget_for_mtu(negotiatedMtu);
}

BOOL rdpudp_test_pop_stream_and_bounds(void)
{
	rdpUdpTunnel* tunnel = (rdpUdpTunnel*)calloc(1, sizeof(*tunnel));
	if (!tunnel)
		return FALSE;
	InitializeCriticalSection(&tunnel->lock);
	tunnel->lockInitialized = TRUE;
	tunnel->state = RDPUDP_TUNNEL_STATE_ACTIVE;

	BOOL ok = TRUE;
	/* 1. Feed 3 RDPEMT DATA frames (small, medium, UINT16_MAX) via BIO_s_mem and pop directly. */
	const size_t sizes[3] = { 13u, 1500u, UINT16_MAX };
	BIO* memBio = BIO_new(BIO_s_mem());
	if (!memBio)
	{
		rdpudp_tunnel_free(tunnel);
		return FALSE;
	}
	(void)BIO_set_mem_eof_return(memBio, -1);
	rdpTls fakeTls = WINPR_C_ARRAY_INIT;
	fakeTls.bio = memBio;
	tunnel->tls = &fakeTls;

	for (size_t i = 0; i < ARRAYSIZE(sizes) && ok; i++)
	{
		const size_t payloadLen = sizes[i];
		const size_t totalLen = RDPTUNNEL_HEADER_LENGTH + payloadLen;
		wStream* frame = Stream_New(nullptr, totalLen);
		if (!frame)
		{
			ok = FALSE;
			break;
		}
		if (!rdpemt_write_tunnel_header(frame, RDPTUNNEL_ACTION_DATA, (UINT16)payloadLen))
			ok = FALSE;
		else
		{
			BYTE* dst = Stream_Pointer(frame);
			for (size_t b = 0; b < payloadLen; b++)
				dst[b] = (BYTE)((i * 31u + b) & 0xFFu);
			Stream_Seek(frame, payloadLen);
			if (BIO_write(memBio, Stream_Buffer(frame), WINPR_ASSERTING_INT_CAST(int, totalLen)) !=
			        WINPR_ASSERTING_INT_CAST(int, totalLen) ||
			    !rdpudp_async_read_plaintext(tunnel))
				ok = FALSE;
		}
		Stream_Free(frame, TRUE);
	}
	tunnel->tls = nullptr;
	BIO_free(memBio);

	if (ok && (tunnel->rxQueuedFrames != 3 || tunnel->rxQueuedBytes != (13u + 1500u + UINT16_MAX)))
		ok = FALSE;

	for (size_t i = 0; i < ARRAYSIZE(sizes) && ok; i++)
	{
		wStream* s = rdpudp_tunnel_pop_stream(tunnel);
		if (!s)
		{
			ok = FALSE;
			break;
		}
		const size_t payloadLen = sizes[i];
		if (Stream_GetPosition(s) != 0 || Stream_Length(s) != payloadLen)
			ok = FALSE;
		const BYTE* buf = Stream_ConstBuffer(s);
		for (size_t b = 0; b < payloadLen && ok; b++)
		{
			if (buf[b] != (BYTE)((i * 31u + b) & 0xFFu))
				ok = FALSE;
		}
		Stream_Release(s);
	}
	if (ok && (rdpudp_tunnel_pop_stream(tunnel) != nullptr || tunnel->rxQueuedFrames != 0 ||
	           tunnel->rxQueuedBytes != 0))
		ok = FALSE;

	/* 2. Hard frame-count limit (RDPUDP_MAX_QUEUED_FRAMES = 128) and ring wrap-around. */
	const BYTE tiny[4] = { 0x10, 0x20, 0x30, 0x40 };
	for (size_t i = 0; i < RDPUDP_MAX_QUEUED_FRAMES && ok; i++)
	{
		if (!rdpudp_async_queue(tunnel, tiny, sizeof(tiny)))
			ok = FALSE;
	}
	if (ok && rdpudp_async_queue(tunnel, tiny, sizeof(tiny)))
		ok = FALSE; /* 129th frame must be rejected */
	if (ok && tunnel->result.droppedPackets != 1)
		ok = FALSE;

	/* Pop 64, enqueue 64 more across circular wrap, verify all 128 stay valid, then let
	 * rdpudp_tunnel_free release remaining streams cleanly without leaks. */
	for (size_t i = 0; i < 64 && ok; i++)
	{
		wStream* s = rdpudp_tunnel_pop_stream(tunnel);
		if (!s || Stream_Length(s) != sizeof(tiny) ||
		    memcmp(Stream_ConstBuffer(s), tiny, sizeof(tiny)) != 0)
			ok = FALSE;
		if (s)
			Stream_Release(s);
	}
	for (size_t i = 0; i < 64 && ok; i++)
	{
		if (!rdpudp_async_queue(tunnel, tiny, sizeof(tiny)))
			ok = FALSE;
	}
	if (ok && tunnel->rxQueuedFrames != RDPUDP_MAX_QUEUED_FRAMES)
		ok = FALSE;

	/* 3. Hard byte limit (RDPUDP_MAX_QUEUED_BYTES = 1 MiB) rejects overflow. */
	while (tunnel->rxQueuedFrames > 0)
	{
		wStream* s = rdpudp_tunnel_pop_stream(tunnel);
		if (s)
			Stream_Release(s);
	}
	BYTE* big = (BYTE*)calloc(1, UINT16_MAX);
	if (!big)
		ok = FALSE;
	else
	{
		size_t pushed = 0;
		while (rdpudp_async_queue(tunnel, big, UINT16_MAX))
			pushed++;
		/* 1 MiB / 65535 == 16 full frames; 17th must be rejected by byte bound. */
		if (pushed != (RDPUDP_MAX_QUEUED_BYTES / UINT16_MAX) ||
		    tunnel->rxQueuedBytes > RDPUDP_MAX_QUEUED_BYTES)
			ok = FALSE;
		free(big);
	}

	rdpudp_tunnel_free(tunnel);
	return ok;
}

BOOL rdpudp_test_adaptive_poll_pacing(void)
{
	const UINT64 now = 100000ULL;
	rdpUdpTunnel* tunnel =
	    rdpudp_test_mock_tunnel_new(INITIATE_REQUEST_PROTOCOL_UDPFECR, RDPUDP_PROTOCOL_VERSION_3,
	                                RDPUDP_TUNNEL_STATE_SYN_SENT, now);
	if (!tunnel)
		return FALSE;

	BOOL ok = TRUE;
	/* 1. Handshake states stay at fast 25 ms cadence. */
	if (rdpudp_tunnel_next_timeout_ms(tunnel, now) != RDPUDP_POLL_FAST_MS)
		ok = FALSE;
	rdpudp_test_mock_tunnel_set_state(tunnel, RDPUDP_TUNNEL_STATE_SECURITY_HANDSHAKE, now);
	if (rdpudp_tunnel_next_timeout_ms(tunnel, now) != RDPUDP_POLL_FAST_MS)
		ok = FALSE;
	rdpudp_test_mock_tunnel_set_state(tunnel, RDPUDP_TUNNEL_STATE_RDPEMT_CREATE, now);
	if (rdpudp_tunnel_next_timeout_ms(tunnel, now) != RDPUDP_POLL_FAST_MS)
		ok = FALSE;

	/* 2. Active & quiescent relaxes to keepalive deadline (8000 ms), NOT 25 ms! */
	rdpudp_test_mock_tunnel_set_state(tunnel, RDPUDP_TUNNEL_STATE_ACTIVE, now);
	if (rdpudp_tunnel_next_timeout_ms(tunnel, now) != RDPUDP2_KEEPALIVE_INTERVAL_MS)
		ok = FALSE;
	/* 5000 ms later -> 3000 ms remaining until keepalive. */
	if (rdpudp_tunnel_next_timeout_ms(tunnel, now + 5000ULL) != 3000u)
		ok = FALSE;

	/* 3. Pending unacked TX packet tightens deadline to 250 ms (UDP2 RTO). */
	rdpudp_test_mock_tunnel_set_pending_tx(tunnel, TRUE, now);
	if (rdpudp_tunnel_next_timeout_ms(tunnel, now) != RDPUDP2_RETRANSMIT_TIMEOUT_MS)
		ok = FALSE;
	/* Nearly due (240 ms elapsed -> 10 ms left) clamps to 25 ms floor. */
	if (rdpudp_tunnel_next_timeout_ms(tunnel, now + 240ULL) != RDPUDP_POLL_FAST_MS)
		ok = FALSE;
	/* Clearing pending relaxes back to 8000 ms. */
	rdpudp_test_mock_tunnel_set_pending_tx(tunnel, FALSE, 0);
	if (rdpudp_tunnel_next_timeout_ms(tunnel, now) != RDPUDP2_KEEPALIVE_INTERVAL_MS)
		ok = FALSE;

	/* 4. Pending ACK forces fast cadence; closed/failed returns UINT32_MAX. */
	tunnel->connection->ackPending = TRUE;
	if (rdpudp_tunnel_next_timeout_ms(tunnel, now) != RDPUDP_POLL_FAST_MS)
		ok = FALSE;
	tunnel->connection->ackPending = FALSE;

	rdpudp_tunnel_mark_failed(tunnel, RDPUDP_CLIENT_FAILURE_TRANSPORT_TIMEOUT);
	if (rdpudp_tunnel_next_timeout_ms(tunnel, now) != UINT32_MAX)
		ok = FALSE;
	rdpudp_tunnel_free(tunnel);

	/* 5. Lossy tunnel out-of-order timeout (200 ms) and DTLS timer deadline. */
	rdpUdpTunnel* lossy =
	    rdpudp_test_mock_tunnel_new(INITIATE_REQUEST_PROTOCOL_UDPFECL, RDPUDP_PROTOCOL_VERSION_2,
	                                RDPUDP_TUNNEL_STATE_ACTIVE, now);
	if (!lossy)
		return FALSE;
	if (rdpudp_tunnel_next_timeout_ms(lossy, now) != RDPUDP1_KEEPALIVE_INTERVAL_MS)
		ok = FALSE;
	lossy->connection->lossyOutOfOrderSinceMs = now;
	if (rdpudp_tunnel_next_timeout_ms(lossy, now) != RDPUDP1_LOSSY_OUT_OF_ORDER_TIMEOUT_MS)
		ok = FALSE;
	lossy->connection->lossyOutOfOrderSinceMs = 0;
	lossy->connection->dtlsTimeoutDeadlineMs = now + 120ULL;
	if (rdpudp_tunnel_next_timeout_ms(lossy, now) != 120u)
		ok = FALSE;
	rdpudp_tunnel_free(lossy);

	return ok;
}

BOOL rdpudp_test_ack_coalescing(void)
{
	BOOL ok = FALSE;
	WSADATA wsa = WINPR_C_ARRAY_INIT;
	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
		return FALSE;

	SOCKET peer = _socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	SOCKET client = _socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (peer == INVALID_SOCKET || client == INVALID_SOCKET)
		goto cleanup;

	struct sockaddr_in addr = WINPR_C_ARRAY_INIT;
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = _htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	int addrLen = sizeof(addr);
	if (_bind(peer, (const struct sockaddr*)&addr, addrLen) != 0 ||
	    _getsockname(peer, (struct sockaddr*)&addr, &addrLen) != 0 ||
	    _connect(client, (const struct sockaddr*)&addr, addrLen) != 0)
		goto cleanup;

	rdpUdpConnection* conn = (rdpUdpConnection*)calloc(1, sizeof(*conn));
	if (!conn)
		goto cleanup;
	rdpUdpClientBootstrapResult result = WINPR_C_ARRAY_INIT;
	result.negotiatedVersion = RDPUDP_PROTOCOL_VERSION_3;
	result.upstreamMtu = RDPUDP_DEFAULT_MTU;
	conn->sock = client;
	client = INVALID_SOCKET; /* owned by conn now */
	conn->result = &result;
	rdpudp_connection_init_sequences(conn, &result);
	conn->deferAck = TRUE;

	ok = TRUE;
	BYTE out[16] = { 0 };
	/* Feed 3 consecutive in-order UDP2 DATA packets (dataSeq 500..502): ACK stays coalesced. */
	for (UINT16 i = 0; i < 3 && ok; i++)
	{
		BYTE wire[32] = { 0 };
		wStream sb = WINPR_C_ARRAY_INIT;
		wStream* s = Stream_StaticInit(&sb, wire, sizeof(wire));
		if (!Stream_SetPosition(s, 1))
			ok = FALSE;
		Stream_Write_UINT16(s, (UINT16)(RDPUDP2_FLAG_DATA | (RDPUDP2_LOG_WINDOW << 12u)));
		Stream_Write_UINT16(s, (UINT16)(500u + i));
		Stream_Write_UINT16(s, (UINT16)(1u + i));
		Stream_Write_UINT8(s, (BYTE)(0x30u + i));
		if (!rdpudp2_finalize_wire_packet(s, RDPUDP2_PACKET_TYPE_DATA))
			ok = FALSE;
		if (rdpudp2_process_datagram(conn, wire, Stream_GetPosition(s), out, sizeof(out), TRUE) !=
		    1)
			ok = FALSE;
	}
	if (ok && (!conn->ackPending || conn->unackedPackets != 3 || result.packetsSent != 0))
		ok = FALSE;

	/* 4th in-order packet hits RDPUDP_MAX_COALESCED_ACKS (4) -> flushes 1 cumulative ACK. */
	if (ok)
	{
		BYTE wire[32] = { 0 };
		wStream sb = WINPR_C_ARRAY_INIT;
		wStream* s = Stream_StaticInit(&sb, wire, sizeof(wire));
		if (!Stream_SetPosition(s, 1))
			ok = FALSE;
		Stream_Write_UINT16(s, (UINT16)(RDPUDP2_FLAG_DATA | (RDPUDP2_LOG_WINDOW << 12u)));
		Stream_Write_UINT16(s, 503u);
		Stream_Write_UINT16(s, 4u);
		Stream_Write_UINT8(s, 0x33u);
		if (!rdpudp2_finalize_wire_packet(s, RDPUDP2_PACKET_TYPE_DATA) ||
		    rdpudp2_process_datagram(conn, wire, Stream_GetPosition(s), out, sizeof(out), TRUE) !=
		        1 ||
		    conn->ackPending || conn->unackedPackets != 0 || result.packetsSent != 1)
			ok = FALSE;
	}

	/* Out-of-order packet (skip 504, arrive 505) must flush ACK vector immediately (0 delay). */
	if (ok)
	{
		BYTE wire[32] = { 0 };
		wStream sb = WINPR_C_ARRAY_INIT;
		wStream* s = Stream_StaticInit(&sb, wire, sizeof(wire));
		if (!Stream_SetPosition(s, 1))
			ok = FALSE;
		Stream_Write_UINT16(s, (UINT16)(RDPUDP2_FLAG_DATA | (RDPUDP2_LOG_WINDOW << 12u)));
		Stream_Write_UINT16(s, 505u);
		Stream_Write_UINT16(s, 6u);
		Stream_Write_UINT8(s, 0x35u);
		if (!rdpudp2_finalize_wire_packet(s, RDPUDP2_PACKET_TYPE_DATA) ||
		    rdpudp2_process_datagram(conn, wire, Stream_GetPosition(s), out, sizeof(out), TRUE) !=
		        0 ||
		    conn->ackPending || result.packetsSent != 2)
			ok = FALSE;
	}

	/* Missing 504 arrives -> closes gap (in-order cumulative), deferred until explicit flush. */
	if (ok)
	{
		BYTE wire[32] = { 0 };
		wStream sb = WINPR_C_ARRAY_INIT;
		wStream* s = Stream_StaticInit(&sb, wire, sizeof(wire));
		if (!Stream_SetPosition(s, 1))
			ok = FALSE;
		Stream_Write_UINT16(s, (UINT16)(RDPUDP2_FLAG_DATA | (RDPUDP2_LOG_WINDOW << 12u)));
		Stream_Write_UINT16(s, 504u);
		Stream_Write_UINT16(s, 5u);
		Stream_Write_UINT8(s, 0x34u);
		if (!rdpudp2_finalize_wire_packet(s, RDPUDP2_PACKET_TYPE_DATA) ||
		    rdpudp2_process_datagram(conn, wire, Stream_GetPosition(s), out, sizeof(out), TRUE) !=
		        1 ||
		    !conn->ackPending || result.packetsSent != 2)
			ok = FALSE;
		if (ok && (!rdpudp_connection_flush_ack(conn) || conn->ackPending || result.packetsSent != 3))
			ok = FALSE;
	}

	rdpudp_connection_free(conn);

cleanup:
	if (client != INVALID_SOCKET)
		closesocket(client);
	if (peer != INVALID_SOCKET)
		closesocket(peer);
	WSACleanup();
	return ok;
}

rdpUdpTunnel* rdpudp_test_mock_tunnel_new(UINT16 requestedProtocol, UINT16 negotiatedVersion,
                                          rdpUdpTunnelState state, UINT64 nowMs)
{
	rdpUdpTunnel* tunnel = (rdpUdpTunnel*)calloc(1, sizeof(*tunnel));
	rdpUdpConnection* conn = (rdpUdpConnection*)calloc(1, sizeof(*conn));
	rdpTls* tls = (rdpTls*)calloc(1, sizeof(*tls));
	BIO* memBio = BIO_new(BIO_s_mem());
	if (!tunnel || !conn || !tls || !memBio)
	{
		BIO_free(memBio);
		free(tls);
		free(conn);
		free(tunnel);
		return nullptr;
	}
	(void)BIO_set_mem_eof_return(memBio, -1);
	tls->bio = memBio;

	InitializeCriticalSection(&tunnel->lock);
	tunnel->lockInitialized = TRUE;
	tunnel->connection = conn;
	tunnel->tls = tls;
	tunnel->requestedProtocol = requestedProtocol;
	tunnel->state = state;
	tunnel->stateStartedMs = nowMs;
	tunnel->result.requestedProtocol = requestedProtocol;
	tunnel->result.lossy = requestedProtocol == INITIATE_REQUEST_PROTOCOL_UDPFECL;
	tunnel->result.negotiatedVersion = negotiatedVersion;
	tunnel->result.upstreamMtu = RDPUDP_DEFAULT_MTU;

	conn->sock = INVALID_SOCKET;
	conn->requestedProtocol = requestedProtocol;
	conn->negotiatedVersion = negotiatedVersion;
	conn->lossy = tunnel->result.lossy;
	conn->wireMtu = RDPUDP_DEFAULT_MTU;
	conn->mtu = RDPUDP_DEFAULT_MTU - RDPUDP1_MAX_WIRE_OVERHEAD;
	conn->recvSequenceInitialized = TRUE;
	conn->lastSendMs = nowMs;
	conn->lastReceiveMs = nowMs;
	conn->result = &tunnel->result;
	return tunnel;
}

void rdpudp_test_mock_tunnel_set_state(rdpUdpTunnel* tunnel, rdpUdpTunnelState state, UINT64 nowMs)
{
	if (!tunnel)
		return;
	EnterCriticalSection(&tunnel->lock);
	tunnel->state = state;
	tunnel->stateStartedMs = nowMs;
	if (tunnel->connection)
	{
		tunnel->connection->lastSendMs = nowMs;
		tunnel->connection->lastReceiveMs = nowMs;
	}
	LeaveCriticalSection(&tunnel->lock);
}

void rdpudp_test_mock_tunnel_set_pending_tx(rdpUdpTunnel* tunnel, BOOL hasPending, UINT64 sentAtMs)
{
	if (!tunnel || !tunnel->connection)
		return;
	EnterCriticalSection(&tunnel->lock);
	rdpudp2_pending_clear(&tunnel->connection->pending[0]);
	if (hasPending)
	{
		tunnel->connection->pending[0].inUse = TRUE;
		tunnel->connection->pending[0].dataSequence = 100u;
		tunnel->connection->pending[0].lastSentMs = sentAtMs;
	}
	LeaveCriticalSection(&tunnel->lock);
}

BOOL rdpudp_test_mock_tunnel_push_rx(rdpUdpTunnel* tunnel, const BYTE* data, size_t length)
{
	if (!tunnel)
		return FALSE;
	EnterCriticalSection(&tunnel->lock);
	const BOOL ok = rdpudp_async_queue(tunnel, data, length);
	LeaveCriticalSection(&tunnel->lock);
	return ok;
}
