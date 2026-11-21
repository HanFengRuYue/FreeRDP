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
	if (!data || length == 0 || length > UINT16_MAX ||
	    tunnel->rxQueuedFrames >= RDPUDP_MAX_QUEUED_FRAMES ||
	    length > RDPUDP_MAX_QUEUED_BYTES - tunnel->rxQueuedBytes)
	{
		tunnel->result.droppedPackets++;
		return FALSE;
	}
	BYTE* buf = (BYTE*)malloc(length);
	if (!buf)
		return FALSE;
	memcpy(buf, data, length);
	wStream* s = Stream_New(buf, length);
	if (!s)
	{
		free(buf);
		return FALSE;
	}
	const size_t tailIndex =
	    (tunnel->rxQueueHead + tunnel->rxQueuedFrames) % RDPUDP_MAX_QUEUED_FRAMES;
	tunnel->rxQueue[tailIndex] = s;
	tunnel->rxQueuedBytes += length;
	tunnel->rxQueuedFrames++;
	return TRUE;
}

static BOOL rdpudp_async_queue_autodetect(rdpUdpTunnel* tunnel, const BYTE* data, size_t length)
{
	if (!data || length == 0 || length > UINT8_MAX ||
	    tunnel->autoDetectQueuedFrames >= RDPUDP_MAX_AUTODETECT_FRAMES ||
	    length > RDPUDP_MAX_AUTODETECT_BYTES - tunnel->autoDetectQueuedBytes)
		return TRUE; /* bounded drop of excess auto-detect subheaders does not kill the tunnel */

	rdpUdpFrame* frame = (rdpUdpFrame*)malloc(sizeof(*frame) + length);
	if (!frame)
		return FALSE;
	frame->next = nullptr;
	frame->length = length;
	memcpy(frame->data, data, length);
	if (tunnel->autoDetectTail)
		tunnel->autoDetectTail->next = frame;
	else
		tunnel->autoDetectHead = frame;
	tunnel->autoDetectTail = frame;
	tunnel->autoDetectQueuedBytes += length;
	tunnel->autoDetectQueuedFrames++;
	return TRUE;
}

static BOOL rdpudp_async_process_subheaders(rdpUdpTunnel* tunnel, const BYTE* data, size_t length)
{
	WINPR_ASSERT(tunnel);
	WINPR_ASSERT(data || (length == 0));

	while (length > 0)
	{
		if (length < 2)
			return FALSE;
		const size_t subHeaderLength = data[0];
		const UINT8 subHeaderType = data[1];
		if (subHeaderLength < 2 || subHeaderLength > length)
			return FALSE;
		if (subHeaderType == RDPTUNNEL_SUBHEADER_AUTODETECT_REQUEST)
		{
			if (!rdpudp_async_queue_autodetect(tunnel, data, subHeaderLength))
				return FALSE;
		}
		data += subHeaderLength;
		length -= subHeaderLength;
	}
	return TRUE;
}

static BOOL rdpudp_async_consume_wire(rdpUdpTunnel* tunnel)
{
	size_t offset = 0;
	while (tunnel->wireLength - offset >= RDPTUNNEL_HEADER_LENGTH)
	{
		const BYTE* header = tunnel->wireBuffer + offset;
		const UINT8 action = header[0] & 0x0Fu;
		const UINT16 payloadLength = (UINT16)(header[1] | ((UINT16)header[2] << 8u));
		const UINT8 headerLength = header[3];
		if (headerLength < RDPTUNNEL_HEADER_LENGTH)
			return FALSE;
		const size_t frameLength = (size_t)headerLength + payloadLength;
		if (frameLength > RDPUDP_MAX_RDPEMT_FRAME)
			return FALSE;
		if (tunnel->wireLength - offset < frameLength)
			break;
		if (headerLength > RDPTUNNEL_HEADER_LENGTH)
		{
			if (!rdpudp_async_process_subheaders(tunnel, header + RDPTUNNEL_HEADER_LENGTH,
			                                     headerLength - RDPTUNNEL_HEADER_LENGTH))
				return FALSE;
		}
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
			/* [MS-RDPEMT] 2.2.2.3: a DATA PDU with PayloadLength == 0 (e.g. carrying only
			 * Auto-Detect subheaders) is valid and produces no DVC payload frame. */
			if (payloadLength > 0 && !rdpudp_async_queue(tunnel, payload, payloadLength))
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
		if (tunnel->wireLength >= RDPUDP_MAX_RDPEMT_FRAME)
			return FALSE;
		if (tunnel->wireCapacity < RDPUDP_MAX_RDPEMT_FRAME &&
		    tunnel->wireCapacity - tunnel->wireLength < 4096)
		{
			size_t capacity = tunnel->wireCapacity ? tunnel->wireCapacity * 2 : 8192;
			if (capacity > RDPUDP_MAX_RDPEMT_FRAME || capacity <= tunnel->wireCapacity)
				capacity = RDPUDP_MAX_RDPEMT_FRAME;
			BYTE* replacement = (BYTE*)realloc(tunnel->wireBuffer, capacity);
			if (!replacement)
				return FALSE;
			tunnel->wireBuffer = replacement;
			tunnel->wireCapacity = capacity;
		}
		const size_t space = tunnel->wireCapacity - tunnel->wireLength;
		if (space == 0)
			return FALSE;
		const int rc = BIO_read(tunnel->tls->bio, tunnel->wireBuffer + tunnel->wireLength,
		                        WINPR_ASSERTING_INT_CAST(int, space));
		if (rc > 0)
		{
			tunnel->wireLength += (size_t)rc;
			if (!rdpudp_async_consume_wire(tunnel))
				return FALSE;
			continue;
		}
		if (BIO_should_retry(tunnel->tls->bio))
			return TRUE;
		/* TLS EOF (rc == 0) or non-retryable error (rc < 0) closes the tunnel. */
		return FALSE;
	}
}

static BOOL rdpudp_async_check_dtls_timeout(rdpUdpTunnel* tunnel)
{
	if (!tunnel || !tunnel->connection || !tunnel->connection->lossy || !tunnel->tls ||
	    !tunnel->tls->ssl)
		return TRUE;

	BOOL expired = FALSE;
	struct timeval timeleft = WINPR_C_ARRAY_INIT;
	if (DTLSv1_get_timeout(tunnel->tls->ssl, &timeleft) > 0)
	{
		if (timeleft.tv_sec == 0 && timeleft.tv_usec == 0)
			expired = TRUE;
	}
	else if (tunnel->connection->dtlsTimeoutDeadlineMs != 0 &&
	         GetTickCount64() >= tunnel->connection->dtlsTimeoutDeadlineMs)
	{
		expired = TRUE;
	}

	if (!expired)
		return TRUE;

	tunnel->connection->dtlsTimerExpired = TRUE;
	const int rc = DTLSv1_handle_timeout(tunnel->tls->ssl);
	if (rc < 0)
	{
		WLog_WARN(TAG, "DTLSv1_handle_timeout failed rc=%d", rc);
		return FALSE;
	}
	if (rc > 0)
	{
		tunnel->result.retransmits++;
		WLog_DBG(TAG, "DTLS flight retransmitted asynchronously");
	}
	return TRUE;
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
	tunnel->result.upstreamMtu = RDPUDP_DEFAULT_MTU;
	InitializeCriticalSection(&tunnel->lock);
	tunnel->lockInitialized = TRUE;
	connection->rdp = rdp;
	connection->sock = INVALID_SOCKET;
	connection->requestedProtocol = requestedProtocol;
	connection->lossy = tunnel->result.lossy;
	connection->wireMtu = RDPUDP_DEFAULT_MTU;
	connection->mtu = RDPUDP_DEFAULT_MTU - RDPUDP1_MAX_WIRE_OVERHEAD;
	connection->readTimeoutMs = 0;
	connection->dtlsRecvTimeoutMs = 0;
	connection->dtlsTimeoutDeadlineMs = 0;
	connection->dtlsTimerExpired = FALSE;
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
	wStream synBuf = WINPR_C_ARRAY_INIT;
	wStream* syn = Stream_StaticInit(&synBuf, tunnel->synPacket, sizeof(tunnel->synPacket));
	if (!rdpudp_write_syn(syn, requestedProtocol, cookie, &tunnel->result.initialSequence))
	{
		Stream_Free(syn, TRUE);
		rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_RESOURCE);
		return tunnel;
	}
	tunnel->synPacketLength = Stream_GetPosition(syn);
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
	const int sent = rdpudp_send_retry(connection->sock, tunnel->synPacket, tunnel->synPacketLength);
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
	const UINT16 negotiated = tunnel->result.negotiatedVersion;
	if ((negotiated != RDPUDP_PROTOCOL_VERSION_1 && negotiated != RDPUDP_PROTOCOL_VERSION_2 &&
	     negotiated != RDPUDP_PROTOCOL_VERSION_3) ||
	    (connection->lossy && negotiated == RDPUDP_PROTOCOL_VERSION_3))
	{
		tunnel->result.failureStage = RDPUDP_CLIENT_FAILURE_UNSUPPORTED_VERSION;
		WLog_WARN(TAG, "RDP-UDP negotiated unsupported version 0x%04" PRIx16 " lossy=%d",
		          negotiated, connection->lossy);
		return FALSE;
	}

	rdpudp_connection_init_sequences(connection, &tunnel->result);
	connection->lastReceiveMs = GetTickCount64();
	if (connection->negotiatedVersion != RDPUDP_PROTOCOL_VERSION_3)
	{
		if (!rdpudp_send_connection_ack(connection))
		{
			tunnel->result.failureStage = RDPUDP_CLIENT_FAILURE_FINAL_ACK;
			return FALSE;
		}
	}

	tunnel->tls = freerdp_tls_new(connection->rdp->context);
	tunnel->pendingBio = rdpudp_connection_new_bio(connection, connection->lossy);
	if (!tunnel->tls || !tunnel->pendingBio)
	{
		tunnel->result.failureStage = RDPUDP_CLIENT_FAILURE_RESOURCE;
		return FALSE;
	}

	rdpSettings* settings = connection->rdp->settings;
	const UINT16 oldMin = freerdp_settings_get_uint16(settings, FreeRDP_TLSMinVersion);
	const UINT16 oldMax = freerdp_settings_get_uint16(settings, FreeRDP_TLSMaxVersion);
	if (connection->lossy)
	{
#ifdef DTLS1_2_VERSION
		if (!freerdp_settings_set_uint16(settings, FreeRDP_TLSMinVersion, DTLS1_2_VERSION))
			WLog_WARN(TAG, "failed to set DTLS1_2_VERSION");
#else
		if (!freerdp_settings_set_uint16(settings, FreeRDP_TLSMinVersion, 0))
			WLog_WARN(TAG, "failed to reset TLSMinVersion for DTLS");
#endif
		if (!freerdp_settings_set_uint16(settings, FreeRDP_TLSMaxVersion, 0))
			WLog_WARN(TAG, "failed to reset TLSMaxVersion for DTLS");
	}
	const SSL_METHOD* method = freerdp_tls_get_ssl_method(connection->lossy, TRUE);
	const TlsHandshakeResult rc = freerdp_tls_connect_ex(tunnel->tls, tunnel->pendingBio, method);
	tunnel->pendingBio = nullptr; /* freerdp_tls_connect_ex owns the BIO after prepare */
	if (connection->lossy)
	{
		if (!freerdp_settings_set_uint16(settings, FreeRDP_TLSMinVersion, oldMin) ||
		    !freerdp_settings_set_uint16(settings, FreeRDP_TLSMaxVersion, oldMax))
			WLog_WARN(TAG, "failed to restore TLS version settings after DTLS init");
	}
	if (rc != TLS_HANDSHAKE_SUCCESS && rc != TLS_HANDSHAKE_CONTINUE)
		return FALSE;
	tunnel->state = RDPUDP_TUNNEL_STATE_SECURITY_HANDSHAKE;
	tunnel->stateStartedMs = GetTickCount64();
	if (rc == TLS_HANDSHAKE_SUCCESS)
	{
		tunnel->result.tlsHandshakeSucceeded = TRUE;
		if (!rdpemt_send_create_request(tunnel->tls, tunnel->requestId, tunnel->cookie))
		{
			tunnel->result.failureStage = RDPUDP_CLIENT_FAILURE_TUNNEL_REQUEST;
			return FALSE;
		}
		tunnel->state = RDPUDP_TUNNEL_STATE_RDPEMT_CREATE;
	}
	return TRUE;
}

BOOL rdpudp_tunnel_poll(rdpUdpTunnel* tunnel)
{
	if (!tunnel)
		return FALSE;

	EnterCriticalSection(&tunnel->lock);
	BOOL ok = TRUE;
	if (tunnel->aborted || tunnel->state == RDPUDP_TUNNEL_STATE_FAILED ||
	    tunnel->state == RDPUDP_TUNNEL_STATE_CLOSED)
	{
		ok = FALSE;
		goto out;
	}

	const UINT64 now = GetTickCount64();
	if (tunnel->state != RDPUDP_TUNNEL_STATE_READY &&
	    tunnel->state != RDPUDP_TUNNEL_STATE_ACTIVE &&
	    now - tunnel->stateStartedMs >= RDPUDP_ASYNC_HANDSHAKE_TIMEOUT_MS)
	{
		rdpudp_async_fail(tunnel, tunnel->state == RDPUDP_TUNNEL_STATE_SYN_SENT
		                              ? RDPUDP_CLIENT_FAILURE_SYN_TIMEOUT
		                              : (tunnel->state == RDPUDP_TUNNEL_STATE_SECURITY_HANDSHAKE
		                                     ? RDPUDP_CLIENT_FAILURE_TLS_HANDSHAKE
		                                     : RDPUDP_CLIENT_FAILURE_TUNNEL_RESPONSE));
		ok = FALSE;
		goto out;
	}

	if (tunnel->state == RDPUDP_TUNNEL_STATE_SYN_SENT)
	{
		BYTE packet[RDPUDP_RECV_BUFFER_SIZE];
		const int received = rdpudp_recv_retry(tunnel->connection->sock, packet, sizeof(packet));
		if (received > 0)
		{
			tunnel->result.bytesReceived += (UINT32)received;
			tunnel->result.packetsReceived++;
			if (rdpudp_parse_syn_ack(packet, (size_t)received, tunnel->result.initialSequence,
			                         &tunnel->result))
			{
				tunnel->result.failureStage = RDPUDP_CLIENT_FAILURE_NONE;
				if (!rdpudp_async_start_security(tunnel))
				{
					const UINT32 stage =
					    tunnel->result.failureStage != RDPUDP_CLIENT_FAILURE_NONE
					        ? tunnel->result.failureStage
					        : RDPUDP_CLIENT_FAILURE_TLS_HANDSHAKE;
					rdpudp_async_fail(tunnel, stage);
				}
				ok = tunnel->state != RDPUDP_TUNNEL_STATE_FAILED;
				goto out;
			}
			tunnel->result.failureStage = RDPUDP_CLIENT_FAILURE_SYN_PARSE;
		}
		else if (received < 0)
		{
			const int error = WSAGetLastError();
			if (error != WSAEWOULDBLOCK && error != WSAEINPROGRESS && error != WSAEINTR)
			{
				tunnel->result.lastSocketError = error;
				rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_SYN_RECV);
				ok = FALSE;
				goto out;
			}
		}
		if (now - tunnel->lastSynMs >= RDPUDP_SYN_TIMEOUT_MS)
		{
			if (tunnel->synAttempts >= RDPUDP_SYN_SEND_ATTEMPTS)
			{
				rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_SYN_TIMEOUT);
				ok = FALSE;
				goto out;
			}
			const int sent =
			    rdpudp_send_retry(tunnel->connection->sock, tunnel->synPacket,
			                      tunnel->synPacketLength);
			if (sent <= 0)
			{
				tunnel->result.lastSocketError = rdpudp_socket_error();
				rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_SYN_SEND);
				ok = FALSE;
				goto out;
			}
			tunnel->result.bytesSent += (UINT32)sent;
			tunnel->result.packetsSent++;
			tunnel->result.retransmits++;
			tunnel->synAttempts++;
			tunnel->lastSynMs = now;
		}
		goto out;
	}

	if (tunnel->state == RDPUDP_TUNNEL_STATE_SECURITY_HANDSHAKE)
	{
		if (!rdpudp_async_check_dtls_timeout(tunnel))
		{
			rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_TLS_HANDSHAKE);
			ok = FALSE;
			goto out;
		}
		tunnel->connection->deferAck = TRUE;
		const TlsHandshakeResult rc = freerdp_tls_handshake(tunnel->tls);
		tunnel->connection->deferAck = FALSE;
		if (rc != TLS_HANDSHAKE_SUCCESS && rc != TLS_HANDSHAKE_CONTINUE)
		{
			rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_TLS_HANDSHAKE);
			ok = FALSE;
			goto out;
		}
		if (!rdpudp_connection_flush_ack(tunnel->connection))
		{
			rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_TLS_HANDSHAKE);
			ok = FALSE;
			goto out;
		}
		if (rc == TLS_HANDSHAKE_SUCCESS)
		{
			tunnel->result.tlsHandshakeSucceeded = TRUE;
			if (!rdpemt_send_create_request(tunnel->tls, tunnel->requestId, tunnel->cookie))
			{
				rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_TUNNEL_REQUEST);
				ok = FALSE;
				goto out;
			}
			tunnel->state = RDPUDP_TUNNEL_STATE_RDPEMT_CREATE;
			tunnel->stateStartedMs = now;
		}
		goto out;
	}

	if (!rdpudp_async_check_dtls_timeout(tunnel))
	{
		rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_TRANSPORT_TIMEOUT);
		ok = FALSE;
		goto out;
	}

	tunnel->connection->deferAck = TRUE;
	const BOOL readOk = rdpudp_async_read_plaintext(tunnel);
	tunnel->connection->deferAck = FALSE;
	if (!readOk)
	{
		const UINT32 stage =
		    tunnel->result.failureStage != RDPUDP_CLIENT_FAILURE_NONE
		        ? tunnel->result.failureStage
		        : (tunnel->state == RDPUDP_TUNNEL_STATE_RDPEMT_CREATE
		               ? RDPUDP_CLIENT_FAILURE_TUNNEL_RESPONSE
		               : RDPUDP_CLIENT_FAILURE_SYN_RECV);
		rdpudp_async_fail(tunnel, stage);
		ok = FALSE;
		goto out;
	}
	if (!rdpudp_connection_flush_ack(tunnel->connection))
	{
		rdpudp_async_fail(tunnel, RDPUDP_CLIENT_FAILURE_TRANSPORT_TIMEOUT);
		ok = FALSE;
		goto out;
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
		ok = FALSE;
	}

out:
	if (tunnel->connection)
		tunnel->connection->deferAck = FALSE;
	LeaveCriticalSection(&tunnel->lock);
	return ok;
}

HANDLE rdpudp_tunnel_get_event(const rdpUdpTunnel* tunnel)
{
	if (!tunnel)
		return nullptr;
	rdpUdpTunnel* mutableTunnel = (rdpUdpTunnel*)tunnel;
	EnterCriticalSection(&mutableTunnel->lock);
	HANDLE event = nullptr;
	if (!tunnel->aborted && tunnel->state != RDPUDP_TUNNEL_STATE_FAILED &&
	    tunnel->state != RDPUDP_TUNNEL_STATE_CLOSED)
		event = tunnel->socketEvent;
	LeaveCriticalSection(&mutableTunnel->lock);
	return event;
}

rdpUdpTunnelState rdpudp_tunnel_get_state(const rdpUdpTunnel* tunnel)
{
	if (!tunnel)
		return RDPUDP_TUNNEL_STATE_CLOSED;
	rdpUdpTunnel* mutableTunnel = (rdpUdpTunnel*)tunnel;
	EnterCriticalSection(&mutableTunnel->lock);
	const rdpUdpTunnelState state = tunnel->state;
	LeaveCriticalSection(&mutableTunnel->lock);
	return state;
}

wStream* rdpudp_tunnel_pop_stream(rdpUdpTunnel* tunnel)
{
	if (!tunnel)
		return nullptr;

	EnterCriticalSection(&tunnel->lock);
	wStream* s = nullptr;
	if (tunnel->rxQueuedFrames > 0)
	{
		s = tunnel->rxQueue[tunnel->rxQueueHead];
		tunnel->rxQueue[tunnel->rxQueueHead] = nullptr;
		tunnel->rxQueueHead = (tunnel->rxQueueHead + 1u) % RDPUDP_MAX_QUEUED_FRAMES;
		tunnel->rxQueuedFrames--;
		const size_t len = s ? Stream_Length(s) : 0;
		tunnel->rxQueuedBytes = (tunnel->rxQueuedBytes >= len) ? (tunnel->rxQueuedBytes - len) : 0;
	}
	LeaveCriticalSection(&tunnel->lock);
	return s;
}

BOOL rdpudp_tunnel_pop_autodetect(rdpUdpTunnel* tunnel, BYTE* data, size_t capacity, size_t* length)
{
	if (length)
		*length = 0;
	if (!tunnel || !data || !length)
		return FALSE;

	EnterCriticalSection(&tunnel->lock);
	BOOL ok = FALSE;
	rdpUdpFrame* frame = tunnel->autoDetectHead;
	if (frame && frame->length <= capacity)
	{
		tunnel->autoDetectHead = frame->next;
		if (!tunnel->autoDetectHead)
			tunnel->autoDetectTail = nullptr;
		if (frame->length > 0)
			memcpy(data, frame->data, frame->length);
		*length = frame->length;
		tunnel->autoDetectQueuedBytes -= frame->length;
		tunnel->autoDetectQueuedFrames--;
		free(frame);
		ok = TRUE;
	}
	LeaveCriticalSection(&tunnel->lock);
	return ok;
}

UINT32 rdpudp_tunnel_next_timeout_ms(const rdpUdpTunnel* tunnel, UINT64 nowMs)
{
	if (!tunnel)
		return UINT32_MAX;

	rdpUdpTunnel* mutableTunnel = (rdpUdpTunnel*)tunnel;
	EnterCriticalSection(&mutableTunnel->lock);
	UINT32 timeoutMs = UINT32_MAX;
	const rdpUdpConnection* conn = tunnel->connection;
	if (tunnel->aborted || !conn || tunnel->state == RDPUDP_TUNNEL_STATE_IDLE ||
	    tunnel->state == RDPUDP_TUNNEL_STATE_FAILED || tunnel->state == RDPUDP_TUNNEL_STATE_CLOSED)
	{
		goto out;
	}

	if (tunnel->state != RDPUDP_TUNNEL_STATE_READY && tunnel->state != RDPUDP_TUNNEL_STATE_ACTIVE)
	{
		/* Handshake phases (SYN, TLS/DTLS, RDPEMT create) use fast cadence. */
		timeoutMs = RDPUDP_POLL_FAST_MS;
		goto out;
	}

	if (conn->readPayload != nullptr || conn->ackPending ||
	    (tunnel->state == RDPUDP_TUNNEL_STATE_ACTIVE && tunnel->rxQueuedFrames > 0) ||
	    tunnel->autoDetectQueuedFrames > 0)
	{
		timeoutMs = RDPUDP_POLL_FAST_MS;
		goto out;
	}

	UINT64 bestDelay = RDPUDP2_KEEPALIVE_INTERVAL_MS;

	if (!conn->lossy)
	{
		const UINT32 rto = (conn->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_3)
		                       ? RDPUDP2_RETRANSMIT_TIMEOUT_MS
		                       : rdpudp1_retransmit_timeout_ms(conn);
		for (size_t x = 0; x < ARRAYSIZE(conn->pending); x++)
		{
			const rdpUdpPendingPacket* pkt = &conn->pending[x];
			if (!pkt->inUse)
				continue;
			const UINT64 deadline = pkt->lastSentMs + rto;
			const UINT64 rem = (deadline > nowMs) ? (deadline - nowMs) : 0;
			if (rem < bestDelay)
				bestDelay = rem;
		}
	}
	else
	{
		if (conn->lossyOutOfOrderSinceMs != 0)
		{
			const UINT64 deadline =
			    conn->lossyOutOfOrderSinceMs + RDPUDP1_LOSSY_OUT_OF_ORDER_TIMEOUT_MS;
			const UINT64 rem = (deadline > nowMs) ? (deadline - nowMs) : 0;
			if (rem < bestDelay)
				bestDelay = rem;
		}
		if (tunnel->tls && tunnel->tls->ssl)
		{
			struct timeval timeleft = WINPR_C_ARRAY_INIT;
			if (DTLSv1_get_timeout(tunnel->tls->ssl, &timeleft) > 0)
			{
				const INT64 ms = rdpudp_timeval_to_ms_clamped(&timeleft);
				const UINT64 rem = ms > 0 ? (UINT64)ms : 0;
				if (rem < bestDelay)
					bestDelay = rem;
			}
			else if (conn->dtlsTimeoutDeadlineMs != 0)
			{
				const UINT64 rem =
				    (conn->dtlsTimeoutDeadlineMs > nowMs) ? (conn->dtlsTimeoutDeadlineMs - nowMs) : 0;
				if (rem < bestDelay)
					bestDelay = rem;
			}
		}
		else if (conn->dtlsTimeoutDeadlineMs != 0)
		{
			const UINT64 rem =
			    (conn->dtlsTimeoutDeadlineMs > nowMs) ? (conn->dtlsTimeoutDeadlineMs - nowMs) : 0;
			if (rem < bestDelay)
				bestDelay = rem;
		}
	}

	const UINT64 keepaliveInterval =
	    (conn->negotiatedVersion == RDPUDP_PROTOCOL_VERSION_3)
	        ? RDPUDP2_KEEPALIVE_INTERVAL_MS
	        : RDPUDP1_KEEPALIVE_INTERVAL_MS;
	const UINT64 lastActivity = (conn->lastSendMs > conn->lastKeepaliveMs)
	                                ? conn->lastSendMs
	                                : conn->lastKeepaliveMs;
	const BOOL canKeepalive =
	    (conn->negotiatedVersion != RDPUDP_PROTOCOL_VERSION_3) || conn->recvSequenceInitialized;
	if (canKeepalive && lastActivity > 0)
	{
		const UINT64 deadline = lastActivity + keepaliveInterval;
		const UINT64 rem = (deadline > nowMs) ? (deadline - nowMs) : 0;
		if (rem < bestDelay)
			bestDelay = rem;
	}

	if (conn->lastReceiveMs > 0)
	{
		const UINT64 deadline = conn->lastReceiveMs + RDPUDP_IDLE_TIMEOUT_MS;
		const UINT64 rem = (deadline > nowMs) ? (deadline - nowMs) : 0;
		if (rem < bestDelay)
			bestDelay = rem;
	}

	if (bestDelay < RDPUDP_POLL_FAST_MS)
		bestDelay = RDPUDP_POLL_FAST_MS;
	if (bestDelay > RDPUDP2_KEEPALIVE_INTERVAL_MS)
		bestDelay = RDPUDP2_KEEPALIVE_INTERVAL_MS;
	timeoutMs = (UINT32)bestDelay;

out:
	LeaveCriticalSection(&mutableTunnel->lock);
	return timeoutMs;
}

void rdpudp_tunnel_set_active(rdpUdpTunnel* tunnel)
{
	if (!tunnel)
		return;
	EnterCriticalSection(&tunnel->lock);
	if (tunnel->state == RDPUDP_TUNNEL_STATE_READY)
		tunnel->state = RDPUDP_TUNNEL_STATE_ACTIVE;
	LeaveCriticalSection(&tunnel->lock);
}

void rdpudp_tunnel_mark_failed(rdpUdpTunnel* tunnel, UINT32 stage)
{
	if (!tunnel)
		return;
	EnterCriticalSection(&tunnel->lock);
	rdpudp_async_fail(tunnel, stage);
	LeaveCriticalSection(&tunnel->lock);
}

void rdpudp_tunnel_snapshot(const rdpUdpTunnel* tunnel, rdpUdpTunnelSnapshot* snapshot)
{
	if (!snapshot)
		return;
	ZeroMemory(snapshot, sizeof(*snapshot));
	if (!tunnel)
		return;
	rdpUdpTunnel* mutableTunnel = (rdpUdpTunnel*)tunnel;
	EnterCriticalSection(&mutableTunnel->lock);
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
	{
		const UINT64 now = GetTickCount64();
		if (now >= tunnel->connection->lastReceiveMs)
			snapshot->idleMillis = now - tunnel->connection->lastReceiveMs;
	}
	LeaveCriticalSection(&mutableTunnel->lock);
}
