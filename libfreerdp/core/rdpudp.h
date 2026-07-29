/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * RDP-UDP client bootstrap
 *
 * Licensed under the Apache License, Version 2.0
 */

#ifndef FREERDP_LIB_CORE_RDPUDP_H
#define FREERDP_LIB_CORE_RDPUDP_H

#include <freerdp/api.h>
#include <freerdp/freerdp.h>

#include <winpr/wtypes.h>
#include <winpr/stream.h>
#include <winpr/winsock.h>

#include "multitransport.h"

typedef struct rdp_udp_tunnel rdpUdpTunnel;

typedef enum
{
	RDPUDP_TUNNEL_STATE_IDLE = 0,
	RDPUDP_TUNNEL_STATE_SYN_SENT = 1,
	RDPUDP_TUNNEL_STATE_SECURITY_HANDSHAKE = 2,
	RDPUDP_TUNNEL_STATE_RDPEMT_CREATE = 3,
	RDPUDP_TUNNEL_STATE_READY = 4,
	RDPUDP_TUNNEL_STATE_ACTIVE = 5,
	RDPUDP_TUNNEL_STATE_FAILED = 6,
	RDPUDP_TUNNEL_STATE_CLOSED = 7
} rdpUdpTunnelState;

typedef struct
{
	UINT32 kind;
	UINT32 state;
	UINT32 negotiatedVersion;
	UINT64 bytesReceived;
	UINT64 bytesSent;
	UINT64 packetsReceived;
	UINT64 packetsSent;
	UINT64 retransmits;
	UINT64 fecRecovered;
	UINT64 droppedPackets;
	UINT64 srttMicros;
	UINT64 idleMillis;
} rdpUdpTunnelSnapshot;

enum
{
	RDPUDP_CLIENT_FAILURE_NONE = 0,
	RDPUDP_CLIENT_FAILURE_UNSUPPORTED_PROTOCOL = 1,
	RDPUDP_CLIENT_FAILURE_INVALID_ENDPOINT = 2,
	RDPUDP_CLIENT_FAILURE_SOCKET_CONNECT = 3,
	RDPUDP_CLIENT_FAILURE_SYN_SEND = 4,
	RDPUDP_CLIENT_FAILURE_SYN_TIMEOUT = 5,
	RDPUDP_CLIENT_FAILURE_SYN_RECV = 6,
	RDPUDP_CLIENT_FAILURE_SYN_PARSE = 7,
	RDPUDP_CLIENT_FAILURE_RESOURCE = 8,
	RDPUDP_CLIENT_FAILURE_FINAL_ACK = 9,
	RDPUDP_CLIENT_FAILURE_UNSUPPORTED_VERSION = 10,
	RDPUDP_CLIENT_FAILURE_TLS_HANDSHAKE = 11,
	RDPUDP_CLIENT_FAILURE_TUNNEL_REQUEST = 12,
	RDPUDP_CLIENT_FAILURE_TUNNEL_RESPONSE = 13,
	RDPUDP_CLIENT_FAILURE_TUNNEL_HR = 14,
	RDPUDP_CLIENT_FAILURE_TRANSPORT_TIMEOUT = 15,
	RDPUDP_CLIENT_FAILURE_UNSUPPORTED_ROUTE = 16
};

typedef struct
{
	BOOL socketOpened;
	BOOL synAckReceived;
	BOOL tlsHandshakeSucceeded;
	BOOL tunnelCreateSucceeded;
	BOOL lossy;
	UINT16 requestedProtocol;
	UINT16 negotiatedVersion;
	UINT32 initialSequence;
	UINT32 serverInitialSequence;
	UINT64 packetsSent;
	UINT64 packetsReceived;
	UINT64 bytesSent;
	UINT64 bytesReceived;
	UINT64 retransmits;
	UINT64 fecRecovered;
	UINT64 droppedPackets;
	UINT64 srttMicros;
	UINT32 failureStage;
	HRESULT tunnelHr;
	int lastSocketError;
} rdpUdpClientBootstrapResult;

WINPR_ATTR_NODISCARD
FREERDP_LOCAL rdpUdpTunnel* rdpudp_tunnel_begin(rdpRdp* rdp, UINT32 requestId,
                                                UINT16 requestedProtocol,
                                                const BYTE cookie[RDPUDP_COOKIE_LEN]);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL rdpudp_tunnel_poll(rdpUdpTunnel* tunnel);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL HANDLE rdpudp_tunnel_get_event(const rdpUdpTunnel* tunnel);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL rdpUdpTunnelState rdpudp_tunnel_get_state(const rdpUdpTunnel* tunnel);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL rdpudp_tunnel_pop_data(rdpUdpTunnel* tunnel, BYTE* data, size_t capacity,
                                          size_t* length);

FREERDP_LOCAL void rdpudp_tunnel_set_active(rdpUdpTunnel* tunnel);

FREERDP_LOCAL void rdpudp_tunnel_snapshot(const rdpUdpTunnel* tunnel,
                                          rdpUdpTunnelSnapshot* snapshot);

/* Deterministic wire-codec entry points used by the native protocol tests and fuzz harnesses. */
FREERDP_API BOOL rdpudp_test_write_syn(wStream* s, UINT16 requestedProtocol,
                                       const BYTE cookie[RDPUDP_COOKIE_LEN],
                                       UINT32* initialSequence);
FREERDP_API BOOL rdpudp_test_parse_syn_ack(const BYTE* data, size_t length,
                                           UINT32 initialSequence,
                                           rdpUdpClientBootstrapResult* result);
WINPR_ATTR_NODISCARD
FREERDP_API SOCKET rdpudp_test_connect_socket(rdpRdp* rdp, int* lastSocketError,
                                              UINT32* failureStage);
FREERDP_API UINT16 rdpudp_test_sequence16_distance(UINT16 from, UINT16 to);
FREERDP_API UINT32 rdpudp_test_sequence32_distance(UINT32 from, UINT32 to);
FREERDP_API BOOL rdpudp_test_write_create_request(wStream* s, UINT32 requestId,
                                                  const BYTE cookie[RDPUDP_COOKIE_LEN]);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL rdpudp_client_bootstrap(rdpRdp* rdp, UINT32 requestId, UINT16 requestedProtocol,
                                           const BYTE cookie[RDPUDP_COOKIE_LEN],
                                           rdpUdpClientBootstrapResult* result);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL rdpudp_client_probe_tunnel(rdpRdp* rdp, UINT32 requestId,
                                              UINT16 requestedProtocol,
                                              const BYTE cookie[RDPUDP_COOKIE_LEN],
                                              rdpUdpClientBootstrapResult* result);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL rdpUdpTunnel* rdpudp_client_open_tunnel(rdpRdp* rdp, UINT32 requestId,
                                                      UINT16 requestedProtocol,
                                                      const BYTE cookie[RDPUDP_COOKIE_LEN],
                                                      rdpUdpClientBootstrapResult* result);

FREERDP_LOCAL void rdpudp_tunnel_set_interactive(rdpUdpTunnel* tunnel, BOOL interactive);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL rdpudp_tunnel_write_data(rdpUdpTunnel* tunnel, const BYTE* data, size_t length);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL int rdpudp_tunnel_read_data(rdpUdpTunnel* tunnel, BYTE* data, size_t length,
                                          int timeoutMs);

FREERDP_LOCAL void rdpudp_tunnel_abort(rdpUdpTunnel* tunnel);

FREERDP_LOCAL const rdpUdpClientBootstrapResult* rdpudp_tunnel_stats(const rdpUdpTunnel* tunnel);

FREERDP_LOCAL void rdpudp_tunnel_free(rdpUdpTunnel* tunnel);

#endif /* FREERDP_LIB_CORE_RDPUDP_H */
