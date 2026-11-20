/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * Multitransport PDUs
 *
 * Copyright 2014 Dell Software <Mike.McDonald@software.dell.com>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef FREERDP_LIB_CORE_MULTITRANSPORT_H
#define FREERDP_LIB_CORE_MULTITRANSPORT_H

typedef struct rdp_multitransport rdpMultitransport;

#include "rdp.h"
#include "state.h"

#include <freerdp/freerdp.h>
#include <freerdp/api.h>

#include <winpr/stream.h>

typedef enum
{
	INITIATE_REQUEST_PROTOCOL_UDPFECR = 0x01,
	INITIATE_REQUEST_PROTOCOL_UDPFECL = 0x02
} MultitransportRequestProtocol;

typedef state_run_t (*MultiTransportRequestCb)(rdpMultitransport* multi, UINT32 reqId,
                                               UINT16 reqProto, const BYTE* cookie);
typedef state_run_t (*MultiTransportResponseCb)(rdpMultitransport* multi, UINT32 reqId,
                                                UINT32 hrResponse);

#define RDPUDP_COOKIE_LEN 16
#define RDPUDP_COOKIE_HASHLEN 32

#define FREERDP_TRANSPORT_SNAPSHOT_VERSION 1
#define FREERDP_TRANSPORT_SNAPSHOT_FIELDS 36
#define FREERDP_UDP_MASK_RELIABLE 0x01u
#define FREERDP_UDP_MASK_LOSSY 0x02u
#define FREERDP_UDP_MASK_UDP2 0x04u

typedef enum
{
	FREERDP_TRANSPORT_PHASE_TCP = 0,
	FREERDP_TRANSPORT_PHASE_NEGOTIATING = 1,
	FREERDP_TRANSPORT_PHASE_WAITING_SOFT_SYNC = 2,
	FREERDP_TRANSPORT_PHASE_ACTIVE = 3,
	FREERDP_TRANSPORT_PHASE_UDP_FAILED = 4,
	FREERDP_TRANSPORT_PHASE_RECONNECTING_TCP = 5
} FreeRDPTransportPhase;

typedef struct
{
	UINT32 tunnelType;
	const UINT32* channelIds;
	size_t channelCount;
} MultitransportSoftSyncList;

WINPR_ATTR_NODISCARD
FREERDP_LOCAL state_run_t multitransport_recv_request(rdpMultitransport* multi, wStream* s);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL state_run_t multitransport_server_request(rdpMultitransport* multi, UINT16 reqProto);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL state_run_t multitransport_recv_response(rdpMultitransport* multi, wStream* s);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL multitransport_client_send_response(rdpMultitransport* multi, UINT32 reqId,
                                                       HRESULT hr);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL size_t multitransport_get_event_handles(rdpMultitransport* multi, HANDLE* handles,
                                                      size_t count);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL int multitransport_check_fds(rdpMultitransport* multi);

WINPR_ATTR_NODISCARD
FREERDP_API BOOL multitransport_prepare_soft_sync(rdpMultitransport* multi,
                                                  const MultitransportSoftSyncList* lists,
                                                  size_t count, UINT32* acceptedTunnelTypes,
                                                  size_t acceptedCapacity, size_t* acceptedCount);

FREERDP_API void multitransport_soft_sync_response_complete(rdpMultitransport* multi, BOOL written);

WINPR_ATTR_NODISCARD
FREERDP_API UINT32 multitransport_resolve_dvc_route(rdpMultitransport* multi, UINT32 channelId,
                                                    size_t* maxPduSize);

WINPR_ATTR_NODISCARD
FREERDP_API BOOL multitransport_send_dvc_data_pinned(rdpMultitransport* multi, UINT32 tunnelMask,
                                                     const BYTE* data, size_t length);

WINPR_ATTR_NODISCARD
FREERDP_API BOOL multitransport_send_dvc_data(rdpMultitransport* multi, UINT32 channelId,
                                              const BYTE* data, size_t length, BOOL* routed);

WINPR_ATTR_NODISCARD
FREERDP_API BOOL multitransport_enqueue_static_vc_data(rdpMultitransport* multi,
                                                       UINT16 staticChannelId, const BYTE* data,
                                                       size_t length);

FREERDP_LOCAL void multitransport_sync_settings(rdpMultitransport* multi,
                                                const rdpSettings* settings);

FREERDP_LOCAL void multitransport_get_snapshot(const rdpMultitransport* multi,
                                               INT64 values[FREERDP_TRANSPORT_SNAPSHOT_FIELDS]);

FREERDP_LOCAL void multitransport_force_tcp_reconnect(rdpMultitransport* multi);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL multitransport_send_autodetect_response(rdpMultitransport* multi,
                                                           const BYTE* data, size_t length);

WINPR_ATTR_NODISCARD
FREERDP_LOCAL BOOL multitransport_ended_connection(const rdpMultitransport* multi);

FREERDP_LOCAL void multitransport_reset(rdpMultitransport* multi);

FREERDP_LOCAL void multitransport_free(rdpMultitransport* multi);

WINPR_ATTR_MALLOC(multitransport_free, 1)
WINPR_ATTR_NODISCARD
FREERDP_LOCAL rdpMultitransport* multitransport_new(rdpRdp* rdp, UINT16 protocol);

/* Deterministic unit test entry points. */
FREERDP_API BOOL multitransport_test_soft_sync_and_state(void);

#endif /* FREERDP_LIB_CORE_MULTITRANSPORT_H */
