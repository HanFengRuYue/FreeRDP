/* Main-loop-owned asynchronous RDP-UDP/RDPEMT state machine. Included by rdpudp.c after the
 * wire codec, BIO adapter, TLS helpers and rdpUdpTunnel allocation helpers are defined. */

static void rdpudp_async_fail(rdpUdpTunnel* tunnel, UINT32 stage)
{
	WINPR_ASSERT(tunnel);
	if (tunnel->state == RDPUDP_TUNNEL_STATE_FAILED ||
	    tunnel->state == RDPUDP_TUNNEL_STATE_CLOSED)
		return;
	tunnel->result.failureStage = stage;
	tunnel->state = RDPUDP_TUNNEL_STATE_FAILED;
}

static BOOL rdpudp_async_queue(rdpUdpTunnel* tunnel, const BYTE* data, size_t length)
{
	if ((!data && length > 0) || length > UINT16_MAX ||
	    tunnel->rxQueuedFrames >= RDPUDP_MAX_QUEUED_FRAMES ||
	    length > RDPUDP_MAX_QUEUED_BYTES - tunnel->rxQueuedBytes)
	{
		tunnel->result.droppedPackets++;
		return FALSE;
	}
	rdpUdpFrame* frame = (rdpUdpFrame*)malloc(sizeof(*frame) + length);
	if (!frame)
		return FALSE;
	frame->next = nullptr;
	frame->length = length;
	if (length > 0)
		memcpy(frame->data, data, length);
	if (tunnel->rxTail)
		tunnel->rxTail->next = frame;
	else
		tunnel->rxHead = frame;
	tunnel->rxTail = frame;
	tunnel->rxQueuedBytes += length;
	tunnel->rxQueuedFrames++;
	return TRUE;
}

static BOOL rdpudp_async_consume_wire(rdpUdpTunnel* tunnel)
{
	size_t offset = 0;
	while (tunnel->wireLength - offset >= RDPTUNNEL_HEADER_LENGTH)
	{
		const BYTE* header = tunnel->wireBuffer + offset;
		const UINT8 low = header[0] & 0x0Fu;
		const UINT8 high = (header[0] >> 4u) & 0x0Fu;
		const UINT8 action = low != 0 ? low : high;
		const UINT16 payloadLength = (UINT16)(header[1] | ((UINT16)header[2] << 8u));
		const UINT8 headerLength = header[3];
		if (headerLength < RDPTUNNEL_HEADER_LENGTH)
			return FALSE;
		const size_t frameLength = (size_t)headerLength + payloadLength;
		if (frameLength > RDPUDP_MAX_RDPEMT_FRAME)
			return FALSE;
		if (tunnel->wireLength - offset < frameLength)
			break;
		const BYTE* payload = header + headerLength;
		if (tunnel->state == RDPUDP_TUNNEL_STATE_RDPEMT_CREATE)
		{
			if (action != RDPTUNNEL_ACTION_CREATERESPONSE ||
			    payloadLength < RDPTUNNEL_CREATE_RESPONSE_PAYLOAD_LENGTH)
				return FALSE;
			wStream buffer = WINPR_C_ARRAY_INIT;
			wStream* s = Stream_StaticInit(&buffer, (BYTE*)payload, payloadLength);
			HRESULT hr = E_ABORT;
			Stream_Read_INT32(s, hr);
			tunnel->result.tunnelHr = hr;
			tunnel->result.tunnelCreateSucceeded = hr == 0;
			if (hr != 0)
			{
				tunnel->result.failureStage = RDPUDP_CLIENT_FAILURE_TUNNEL_HR;
				return FALSE;
			}
			tunnel->result.failureStage = RDPUDP_CLIENT_FAILURE_NONE;
			tunnel->state = RDPUDP_TUNNEL_STATE_READY;
			tunnel->stateStartedMs = GetTickCount64();
		}
		else if (action == RDPTUNNEL_ACTION_DATA)
		{
			if (!rdpudp_async_queue(tunnel, payload, payloadLength))
				return FALSE;
		}
		else
			return FALSE;
		offset += frameLength;
	}
	if (offset > 0)
	{
		const size_t remaining = tunnel->wireLength - offset;
		if (remaining > 0)
			memmove(tunnel->wireBuffer, tunnel->wireBuffer + offset, remaining);
		tunnel->wireLength = remaining;
	}
	return TRUE;
}

static BOOL rdpudp_async_read_plaintext(rdpUdpTunnel* tunnel)
{
	for (;;)
	{
		if (tunnel->wireCapacity - tunnel->wireLength < 4096)
		{
			size_t capacity = tunnel->wireCapacity ? tunnel->wireCapacity * 2 : 8192;
			if (capacity > RDPUDP_MAX_RDPEMT_FRAME || capacity <= tunnel->wireCapacity)
				capacity = RDPUDP_MAX_RDPEMT_FRAME;
			if (capacity - tunnel->wireLength < 4096)
				return FALSE;
			BYTE* replacement = (BYTE*)realloc(tunnel->wireBuffer, capacity);
			if (!replacement)
				return FALSE;
			tunnel->wireBuffer = replacement;
			tunnel->wireCapacity = capacity;
		}
		const int rc = BIO_read(tunnel->tls->bio, tunnel->wireBuffer + tunnel->wireLength,
		                        WINPR_ASSERTING_INT_CAST(int,
		                                                   tunnel->wireCapacity - tunnel->wireLength));
		if (rc > 0)
		{
			tunnel->wireLength += (size_t)rc;
			if (!rdpudp_async_consume_wire(tunnel))
				return FALSE;
			continue;
		}
		if (BIO_should_retry(tunnel->tls->bio))
			return TRUE;
		return rc == 0;
	}
}

rdpUdpTunnel* rdpudp_tunnel_begin(rdpRdp* rdp, UINT32 requestId, UINT16 requestedProtocol,
                                  const BYTE cookie[RDPUDP_COOKIE_LEN])
{
	if (!rdp || !rdp->settings || !cookie)
		return nullptr;
	rdpUdpTunnel* tunnel = (rdpUdpTunnel*)calloc(1, sizeof(*tunnel));
	rdpUdpConnection* connection = (rdpUdpConnection*)calloc(1, sizeof(*connection));
	if (!tunnel || !connection)
	{
		free(tunnel);
		free(connection);
		return nullptr;
	}
	tunnel->connection = connection;
	tunnel->requestId = requestId;
	tunnel->requestedProtocol = requestedProtocol;
	memcpy(tunnel->cookie, cookie, sizeof(tunnel->cookie));
	tunnel->result.requestedProtocol = requestedProtocol;
	tunnel->result.lossy = requestedProtocol == INITIATE_REQUEST_PROTOCOL_UDPFECL;
	InitializeCriticalSection(&tunnel->lock);
	tunnel->lockInitialized = TRUE;
	connection->rdp = rdp;
	connection->sock = INVALID_SOCKET;
	connection->requestedProtocol = requestedProtocol;
	connection->lossy = tunnel->result.lossy;
	connection->readTimeoutMs = 0;
	connection->recvTimeoutMs = 0;
	connection->result = &tunnel->result;
	if (requestedProtocol != INITIATE_REQUEST_PROTOCOL_UDPFECR &&
	    requestedProtocol != INITIATE_REQUEST_PROTOCOL_UDPFECL)
	{
		rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_UNSUPPORTED_PROTOCOL);
		return tunnel;
	}

	const char* hostname = freerdp_settings_get_string(rdp->settings, FreeRDP_ServerHostname);
	const UINT32 port = freerdp_settings_get_uint32(rdp->settings, FreeRDP_ServerPort);
	if (!hostname || port == 0 || port > UINT16_MAX)
	{
		rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_INVALID_ENDPOINT);
		return tunnel;
	}
	wStream* syn = Stream_New(nullptr, RDPUDP_DEFAULT_MTU);
	if (!syn || !rdpudp_write_syn(syn, requestedProtocol, cookie, &tunnel->result.initialSequence))
	{
		Stream_Free(syn, TRUE);
		rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_RESOURCE);
		return tunnel;
	}
	tunnel->synPacketLength = Stream_GetPosition(syn);
	memcpy(tunnel->synPacket, Stream_Buffer(syn), tunnel->synPacketLength);
	Stream_Free(syn, TRUE);
	connection->sock = rdpudp_connect_socket(rdp, &tunnel->result.lastSocketError,
	                                       &tunnel->result.failureStage);
	if (connection->sock == INVALID_SOCKET)
	{
		rdpudp_async_fail(tunnel, tunnel->result.failureStage);
		return tunnel;
	}
	tunnel->result.socketOpened = TRUE;
	tunnel->socketEvent = WSACreateEvent();
	if (!tunnel->socketEvent ||
	    WSAEventSelect(connection->sock, tunnel->socketEvent, FD_READ | FD_CLOSE) != 0)
	{
		tunnel->result.lastSocketError = WSAGetLastError();
		rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_SOCKET_CONNECT);
		return tunnel;
	}
	const int sent = _send(connection->sock, (const char*)tunnel->synPacket,
	                       WINPR_ASSERTING_INT_CAST(int, tunnel->synPacketLength), 0);
	if (sent != WINPR_ASSERTING_INT_CAST(int, tunnel->synPacketLength))
	{
		tunnel->result.lastSocketError = rdpudp_socket_error();
		rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_SYN_SEND);
		return tunnel;
	}
	tunnel->result.bytesSent += (UINT32)sent;
	tunnel->result.packetsSent++;
	tunnel->synAttempts = 1;
	tunnel->lastSynMs = tunnel->stateStartedMs = GetTickCount64();
	tunnel->state = RDPUDP_TUNNEL_STATE_SYN_SENT;
	return tunnel;
}

static BOOL rdpudp_async_start_security(rdpUdpTunnel* tunnel)
{
	rdpUdpConnection* connection = tunnel->connection;
	connection->negotiatedVersion = tunnel->result.negotiatedVersion;
	connection->sendSequence = tunnel->result.initialSequence + 1u;
	connection->codedSequence = tunnel->result.initialSequence + 1u;
	connection->recvSequence = tunnel->result.serverInitialSequence;
	connection->recvReadSequence = tunnel->result.serverInitialSequence;
	connection->recvAckHigh = tunnel->result.serverInitialSequence;
	connection->mtu = RDPUDP_DEFAULT_MTU - 64;
	connection->lastReceiveMs = GetTickCount64();
	if (!rdpudp_send_connection_ack(connection))
		return FALSE;
	tunnel->tls = freerdp_tls_new(connection->rdp->context);
	tunnel->pendingBio = rdpudp_connection_new_bio(connection, connection->lossy);
	if (!tunnel->tls || !tunnel->pendingBio)
		return FALSE;

	rdpSettings* settings = connection->rdp->settings;
	const UINT16 oldMin = freerdp_settings_get_uint16(settings, FreeRDP_TLSMinVersion);
	const UINT16 oldMax = freerdp_settings_get_uint16(settings, FreeRDP_TLSMaxVersion);
	if (connection->lossy)
	{
#ifdef DTLS1_2_VERSION
		(void)freerdp_settings_set_uint16(settings, FreeRDP_TLSMinVersion, DTLS1_2_VERSION);
#else
		(void)freerdp_settings_set_uint16(settings, FreeRDP_TLSMinVersion, 0);
#endif
		(void)freerdp_settings_set_uint16(settings, FreeRDP_TLSMaxVersion, 0);
	}
	const SSL_METHOD* method = freerdp_tls_get_ssl_method(connection->lossy, TRUE);
	const TlsHandshakeResult rc = freerdp_tls_connect_ex(tunnel->tls, tunnel->pendingBio, method);
	tunnel->pendingBio = nullptr; /* freerdp_tls_connect_ex owns the BIO after prepare */
	if (connection->lossy)
	{
		(void)freerdp_settings_set_uint16(settings, FreeRDP_TLSMinVersion, oldMin);
		(void)freerdp_settings_set_uint16(settings, FreeRDP_TLSMaxVersion, oldMax);
	}
	if (rc != TLS_HANDSHAKE_SUCCESS && rc != TLS_HANDSHAKE_CONTINUE)
		return FALSE;
	tunnel->state = RDPUDP_TUNNEL_STATE_SECURITY_HANDSHAKE;
	tunnel->stateStartedMs = GetTickCount64();
	if (rc == TLS_HANDSHAKE_SUCCESS)
	{
		tunnel->result.tlsHandshakeSucceeded = TRUE;
		if (!rdpemt_send_create_request(tunnel->tls, tunnel->requestId, tunnel->cookie))
			return FALSE;
		tunnel->state = RDPUDP_TUNNEL_STATE_RDPEMT_CREATE;
	}
	return TRUE;
}

BOOL rdpudp_tunnel_poll(rdpUdpTunnel* tunnel)
{
	if (!tunnel || tunnel->aborted || tunnel->state == RDPUDP_TUNNEL_STATE_FAILED ||
	    tunnel->state == RDPUDP_TUNNEL_STATE_CLOSED)
		return FALSE;
	const UINT64 now = GetTickCount64();
	if (tunnel->state != RDPUDP_TUNNEL_STATE_READY &&
	    tunnel->state != RDPUDP_TUNNEL_STATE_ACTIVE &&
	    now - tunnel->stateStartedMs >= RDPUDP_ASYNC_HANDSHAKE_TIMEOUT_MS)
	{
		rdpudp_async_fail(tunnel, tunnel->state == RDPUDP_TUNNEL_STATE_SYN_SENT
		                                ? RDPUDP_CLIENT_FAILURE_SYN_TIMEOUT
		                                : RDPUDP_CLIENT_FAILURE_TUNNEL_RESPONSE);
		return FALSE;
	}
	if (tunnel->state == RDPUDP_TUNNEL_STATE_SYN_SENT)
	{
		BYTE packet[RDPUDP_RECV_BUFFER_SIZE] = { 0 };
		const int received = _recv(tunnel->connection->sock, (char*)packet, sizeof(packet), 0);
		if (received > 0)
		{
			tunnel->result.bytesReceived += (UINT32)received;
			tunnel->result.packetsReceived++;
			if (rdpudp_parse_syn_ack(packet, (size_t)received, tunnel->result.initialSequence,
			                         &tunnel->result))
			{
				if (!rdpudp_async_start_security(tunnel))
					rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_TLS_HANDSHAKE);
				return tunnel->state != RDPUDP_TUNNEL_STATE_FAILED;
			}
			tunnel->result.failureStage = RDPUDP_CLIENT_FAILURE_SYN_PARSE;
		}
		else if (received < 0)
		{
			const int error = WSAGetLastError();
			if (error != WSAEWOULDBLOCK && error != WSAEINPROGRESS)
			{
				tunnel->result.lastSocketError = error;
				rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_SYN_RECV);
				return FALSE;
			}
		}
		if (now - tunnel->lastSynMs >= RDPUDP_SYN_TIMEOUT_MS)
		{
			if (tunnel->synAttempts >= RDPUDP_SYN_SEND_ATTEMPTS)
			{
				rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_SYN_TIMEOUT);
				return FALSE;
			}
			const int sent = _send(tunnel->connection->sock, (const char*)tunnel->synPacket,
			                       WINPR_ASSERTING_INT_CAST(int, tunnel->synPacketLength), 0);
			if (sent <= 0)
			{
				tunnel->result.lastSocketError = rdpudp_socket_error();
				rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_SYN_SEND);
				return FALSE;
			}
			tunnel->result.bytesSent += (UINT32)sent;
			tunnel->result.packetsSent++;
			tunnel->result.retransmits++;
			tunnel->synAttempts++;
			tunnel->lastSynMs = now;
		}
		return TRUE;
	}
	if (tunnel->state == RDPUDP_TUNNEL_STATE_SECURITY_HANDSHAKE)
	{
		const TlsHandshakeResult rc = freerdp_tls_handshake(tunnel->tls);
		if (rc != TLS_HANDSHAKE_SUCCESS && rc != TLS_HANDSHAKE_CONTINUE)
		{
			rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_TLS_HANDSHAKE);
			return FALSE;
		}
		if (rc == TLS_HANDSHAKE_SUCCESS)
		{
			tunnel->result.tlsHandshakeSucceeded = TRUE;
			if (!rdpemt_send_create_request(tunnel->tls, tunnel->requestId, tunnel->cookie))
			{
				rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_TUNNEL_REQUEST);
				return FALSE;
			}
			tunnel->state = RDPUDP_TUNNEL_STATE_RDPEMT_CREATE;
			tunnel->stateStartedMs = now;
		}
		return TRUE;
	}
	if (!rdpudp_async_read_plaintext(tunnel))
	{
		rdpudp_async_fail(tunnel, tunnel->state == RDPUDP_TUNNEL_STATE_RDPEMT_CREATE
		                                ? RDPUDP_CLIENT_FAILURE_TUNNEL_RESPONSE
		                                : RDPUDP_CLIENT_FAILURE_SYN_RECV);
		return FALSE;
	}
	BOOL maintenanceOk = TRUE;
	if (tunnel->connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_1 ||
	    tunnel->connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_2)
		maintenanceOk = rdpudp1_maintenance(tunnel->connection);
	else if (tunnel->connection->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_3)
		maintenanceOk = rdpudp2_maintenance(tunnel->connection);
	if (!maintenanceOk)
	{
		rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_TRANSPORT_TIMEOUT);
		return FALSE;
	}
	return TRUE;
}

HANDLE rdpudp_tunnel_get_event(const rdpUdpTunnel* tunnel)
{
	return tunnel ? tunnel->socketEvent : nullptr;
}

rdpUdpTunnelState rdpudp_tunnel_get_state(const rdpUdpTunnel* tunnel)
{
	return tunnel ? tunnel->state : RDPUDP_TUNNEL_STATE_CLOSED;
}

BOOL rdpudp_tunnel_pop_data(rdpUdpTunnel* tunnel, BYTE* data, size_t capacity, size_t* length)
{
	if (length)
		*length = 0;
	if (!tunnel || !data || !length || !tunnel->rxHead)
		return FALSE;
	rdpUdpFrame* frame = tunnel->rxHead;
	if (frame->length > capacity)
		return FALSE;
	tunnel->rxHead = frame->next;
	if (!tunnel->rxHead)
		tunnel->rxTail = nullptr;
	memcpy(data, frame->data, frame->length);
	*length = frame->length;
	tunnel->rxQueuedBytes -= frame->length;
	tunnel->rxQueuedFrames--;
	free(frame);
	return TRUE;
}

void rdpudp_tunnel_set_active(rdpUdpTunnel* tunnel)
{
	if (tunnel && tunnel->state == RDPUDP_TUNNEL_STATE_READY)
		tunnel->state = RDPUDP_TUNNEL_STATE_ACTIVE;
}

void rdpudp_tunnel_snapshot(const rdpUdpTunnel* tunnel, rdpUdpTunnelSnapshot* snapshot)
{
	if (!snapshot)
		return;
	ZeroMemory(snapshot, sizeof(*snapshot));
	if (!tunnel)
		return;
	snapshot->kind = tunnel->result.requestedProtocol == INITIATE_REQUEST_PROTOCOL_UDPFECL
	                     ? 2u
	                     : (tunnel->result.negotiatedVersion == RDPUDP_PROTOCOL_VERSION_3 ? 4u
	                                                                                       : 1u);
	snapshot->state = tunnel->state;
	snapshot->negotiatedVersion = tunnel->result.negotiatedVersion;
	snapshot->bytesReceived = tunnel->result.bytesReceived;
	snapshot->bytesSent = tunnel->result.bytesSent;
	snapshot->packetsReceived = tunnel->result.packetsReceived;
	snapshot->packetsSent = tunnel->result.packetsSent;
	snapshot->retransmits = tunnel->result.retransmits;
	snapshot->fecRecovered = tunnel->result.fecRecovered;
	snapshot->droppedPackets = tunnel->result.droppedPackets;
	snapshot->srttMicros = tunnel->result.srttMicros;
	if (tunnel->connection && tunnel->connection->lastReceiveMs > 0)
		snapshot->idleMillis = GetTickCount64() - tunnel->connection->lastReceiveMs;
}
