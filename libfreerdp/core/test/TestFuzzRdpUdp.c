/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * RDP-UDP wire parser fuzz entry point
 *
 * Licensed under the Apache License, Version 2.0
 */

#include <stdint.h>
#include <string.h>

#include "../rdpudp.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (!data)
		return 0;
	rdpUdpClientBootstrapResult result = WINPR_C_ARRAY_INIT;
	UINT32 expectedSequence = 0;
	if (size >= sizeof(expectedSequence))
		memcpy(&expectedSequence, data, sizeof(expectedSequence));
	(void)rdpudp_test_parse_syn_ack(data, size, expectedSequence, &result);
	return 0;
}
